package com.appshield.desktop

import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.flow.first
import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.io.path.*

@EnabledIfEnvironmentVariable(named = "APPSHIELD_RUN_E2E", matches = "true")
class EngineIntegrationTest {
    @TempDir lateinit var storage: Path

    @Test @Timeout(value = 15, unit = TimeUnit.MINUTES)
    fun `desktop engine builds signs and verifies a real flavored Android application`() = runBlocking {
        val root = Path.of(System.getProperty("appshield.root"))
        val fixture = storage.resolve("选择的 Android 工程")
        val sample = root.resolve("samples/android")
        Assumptions.assumeTrue(Files.isDirectory(sample), "samples/android is excluded from public repository")
        Files.walk(sample).use { paths -> paths.filter { it.isRegularFile() }
            .filter { path -> sample.relativize(path).none { it.toString() in setOf("build", ".gradle", ".kotlin", ".cxx") } }
            .filter { it.fileName.toString() !in setOf("local.properties", ".appshield-build.lock") }
            .forEach { path ->
                val target = fixture.resolve(sample.relativize(path))
                Files.createDirectories(target.parent)
                Files.copy(path, target)
            }
        }
        val fixtureSettings = fixture.resolve("settings.gradle.kts")
        fixtureSettings.writeText(fixtureSettings.readText()
            .replace("../../shield-gradle-plugin", root.resolve("shield-gradle-plugin").toString().replace('\\', '/'))
            .replace("../../build/repo", root.resolve("build/repo").toString().replace('\\', '/')))
        val algorithm = fixture.resolve("app/src/main/java/com/appshield/sample/CoreAlgorithm.java")
        algorithm.writeText("""
            package com.appshield.sample;
            public final class CoreAlgorithm {
                public static int fingerprint(int left, int right) {
                    int value = left ^ 0x045d9f3b;
                    for (int i = 0; i < (right & 15) + 1; i++) {
                        value = (value * 33) ^ (value >>> 7) ^ i;
                        if (value < 0) value ^= 0x5a5a5a5a;
                    }
                    return value + right;
                }
                public static int unsupported(String text) { return text.length(); }
            }
        """.trimIndent())
        val activity = fixture.resolve("app/src/main/java/com/appshield/sample/MainActivity.java")
        activity.writeText(activity.readText().replace("text.setText(result);", """
            int fingerprint = CoreAlgorithm.fingerprint(12345, 17);
            if (fingerprint != 335263212) throw new IllegalStateException("VM behavior mismatch: " + fingerprint);
            result += "\nVM fingerprint: " + fingerprint;
            text.setText(result);
        """.trimIndent()))
        val wrapper = fixture.resolve("gradle/wrapper/gradle-wrapper.properties")
        Files.createDirectories(wrapper.parent)
        Files.copy(root.resolve("gradle/wrapper/gradle-wrapper.properties"), wrapper)
        val javaHome = System.getenv("APPSHIELD_JAVA_HOME") ?: System.getProperty("java.home")
        val keyStore = storage.resolve("test-release.p12")
        // Disposable fixture identity, never a production signing key.
        val keytool = ProcessBuilder(Path.of(javaHome, "bin", executable("keytool")).toString(), "-genkeypair", "-storetype", "PKCS12", "-keystore", keyStore.toString(), "-alias", "sample", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2", "-dname", "CN=AppShield Integration Fixture", "-storepass", "fixture-password", "-keypass", "fixture-password").redirectErrorStream(true).start()
        val output = keytool.inputStream.bufferedReader().readText()
        assertTrue(keytool.waitFor(30, TimeUnit.SECONDS), output)
        assertEquals(0, keytool.exitValue(), output)
        val settings = ProjectSettings(
            project = fixture.toString(), module = ":app", variant = "prodRelease",
            packages = "com.appshield.sample,com.appshield.rules", ownedModules = ":rules",
            sdk = ProjectSettings().sdk,
            javaHome = Path.of(javaHome, "bin").toString(), gradleHome = storage.resolve("unused-stale-gradle").toString(),
            keystore = keyStore.toString(), alias = "sample",
            promptInjection = true,
            methodVm = true,
            methodVmSelectors = "com.appshield.sample.CoreAlgorithm#fingerprint(II)I",
            channels = "xiaomi,oppo",
        )
        ShieldEngine(storage.resolve("client-data")).use { engine ->
            engine.describe(settings)
            val described = withTimeout(120_000) { engine.state.first { !it.busy && (it.profile != null || it.error != null) } }
            assertNull(described.error, described.logs.joinToString("\n"))
            assertNotNull(described.profile)
            assertTrue(described.logs.any { it.contains("工程 Wrapper") })
            assertTrue(engine.loadSettings().autoGradle)
            assertEquals(Path.of(javaHome).toAbsolutePath().normalize().toString(), engine.loadSettings().javaHome)
            val input = "fixture-password".toCharArray()
            val job = requireNotNull(engine.build(settings, input))
            input.fill('\u0000')
            job.join()
            val result = engine.state.value
            assertNull(result.error, result.logs.joinToString("\n"))
            assertFalse(result.busy)
            assertTrue(result.outputs.isNotEmpty())
            assertEquals(settings.promptInjectionText, engine.loadSettings().promptInjectionText)
            assertTrue(engine.loadSettings().promptInjection)
            assertTrue(engine.loadSettings().methodVm)
            assertEquals(settings.methodVmSelectors, engine.loadSettings().methodVmSelectors)
            assertEquals("xiaomi,oppo", engine.loadSettings().channels)
            assertEquals(3, result.outputs.size)
            assertNull(ArtifactPipeline.readChannel(result.outputs[0]))
            assertEquals("xiaomi", ArtifactPipeline.readChannel(result.outputs[1]))
            assertEquals("oppo", ArtifactPipeline.readChannel(result.outputs[2]))
            for (apk in result.outputs) {
                assertTrue(Files.size(apk) > 0)
                val manifest = ArtifactPipeline.verifyIntegrity(apk)
                assertEquals("com.appshield.sample", manifest.getValue("applicationId").jsonPrimitive.content)
                assertTrue(manifest.getValue("entries").jsonArray.any { it.jsonObject.getValue("path").jsonPrimitive.content == ArtifactPipeline.PROMPT_ASSET_PATH })
                assertTrue(manifest.getValue("entries").jsonArray.any { it.jsonObject.getValue("path").jsonPrimitive.content.endsWith("/libappshield_vm.so") })
                assertTrue(ArtifactPipeline.verifyPromptInjection(apk, settings.promptInjectionText).getValue("markerPresent").jsonPrimitive.boolean)
            }
            val cliOutDir = storage.resolve("cli-channels")
            val cliSummary = writeChannelsCli(result.outputs[0], cliOutDir, "huawei,vivo", Path.of(settings.sdk))
            val cliOutputs = cliSummary.getValue("outputs").jsonArray
            assertEquals(listOf("huawei", "vivo"), cliOutputs.map { it.jsonObject.getValue("channel").jsonPrimitive.content })
            for (entry in cliOutputs) {
                val obj = entry.jsonObject
                assertTrue(obj.getValue("signatureVerified").jsonPrimitive.boolean)
                assertTrue(obj.getValue("integrityVerified").jsonPrimitive.boolean)
                assertEquals(obj.getValue("channel").jsonPrimitive.content, ArtifactPipeline.readChannel(Path.of(obj.getValue("path").jsonPrimitive.content)))
            }
            val reportPath = requireNotNull(result.jobDirectory).resolve("report.json")
            val report = reportJson.parseToJsonElement(reportPath.readText()).jsonObject
            assertEquals("PENDING_TESTS", report.getValue("delivery").jsonPrimitive.content)
            assertEquals(listOf("xiaomi", "oppo"), report.getValue("walleChannels").jsonArray.map { it.jsonPrimitive.content })
            assertTrue(report.getValue("checks").jsonArray.any {
                it.jsonObject.getValue("id").jsonPrimitive.content == "WALLE_CHANNELS" &&
                    it.jsonObject.getValue("status").jsonPrimitive.content == "PASS"
            })
            assertTrue(report.getValue("experimental").jsonPrimitive.boolean)
            assertEquals("NOT_EVALUATED", report.getValue("promptInjection").jsonObject.getValue("effectiveness").jsonPrimitive.content)
            assertTrue(report.getValue("artifacts").jsonArray.all { it.jsonObject.getValue("promptInjection").jsonObject.getValue("markerPresent").jsonPrimitive.boolean })
            val coverage = report.getValue("methodVm").jsonObject
            assertTrue(coverage.getValue("enabled").jsonPrimitive.boolean)
            assertEquals(1, coverage.getValue("protectedCount").jsonPrimitive.int)
            assertTrue(coverage.getValue("methods").jsonArray.any {
                val method = it.jsonObject
                method.getValue("location").jsonPrimitive.content.endsWith("CoreAlgorithm#fingerprint(II)I") &&
                    method.getValue("status").jsonPrimitive.content == "VM_PROTECTED"
            })
            assertEquals(coverage, result.methodVm)
            val snapshot = reportJson.parseToJsonElement(requireNotNull(result.jobDirectory).resolve("snapshot.json").readText()).jsonObject
                .getValue("protection").jsonObject.getValue("methodVm").jsonObject
            assertTrue(snapshot.getValue("enabled").jsonPrimitive.boolean)
            assertEquals(listOf(settings.methodVmSelectors), snapshot.getValue("selectors").jsonArray.map { it.jsonPrimitive.content })
            assertTrue(requireNotNull(result.jobDirectory).resolve("diagnostics/mapping.txt").isRegularFile())
            val jobDirectory = requireNotNull(result.jobDirectory)
            val evidence = root.resolve("desktop-app/build/e2e-evidence/${jobDirectory.fileName}")
            Files.walk(jobDirectory).use { paths -> paths.filter { it.isRegularFile() }.forEach { path ->
                val relative = jobDirectory.relativize(path)
                if (relative.first().toString() in setOf("artifacts", "diagnostics") || relative.toString() in setOf("report.json", "report.md", "snapshot.json", "state.json")) {
                    val target = evidence.resolve(relative)
                    Files.createDirectories(target.parent)
                    Files.copy(path, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                }
            } }
            System.getenv("APPSHIELD_DEVICE_FIXTURE")?.takeIf { it.isNotBlank() }?.let { directory ->
                // Export only this disposable fixture identity for same-signer tamper tests.
                val target = Path.of(directory)
                Files.createDirectories(target)
                Files.copy(keyStore, target.resolve("fixture.p12"), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                target.resolve("fixture.p12").toFile().setReadable(false, false)
                target.resolve("fixture.p12").toFile().setReadable(true, true)
                Files.copy(result.outputs.first(), target.resolve("original.apk"), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                Files.copy(jobDirectory.resolve("report.json"), target.resolve("report.json"), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            }
            System.getenv("APPSHIELD_VM_BASELINE")?.takeIf { it.isNotBlank() }?.let { directory ->
                val target = Path.of(directory)
                Files.createDirectories(target)
                val baselinePassword = "fixture-password".toCharArray()
                requireNotNull(engine.build(settings.copy(methodVm = false), baselinePassword)).join()
                baselinePassword.fill('\u0000')
                val baseline = engine.state.value
                assertNull(baseline.error, baseline.logs.joinToString("\n"))
                Files.copy(baseline.outputs.first(), target.resolve("baseline.apk"), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                Files.copy(requireNotNull(baseline.jobDirectory).resolve("report.json"), target.resolve("baseline-report.json"), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            }
            println("AppShield E2E evidence: $evidence")
        }
    }
}
