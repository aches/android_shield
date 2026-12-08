package com.appshield.desktop

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile
import kotlin.io.path.*

@EnabledIfEnvironmentVariable(named = "APPSHIELD_RUN_E2E", matches = "true")
class ToolchainCompatibilityTest {
    @TempDir lateinit var storage: Path

    @ParameterizedTest(name = "signed pipeline on Gradle {0}, AGP {1}")
    @CsvSource("7.5,7.4.2", "7.6.3,7.3.1", "8.2.1,8.2.1", "8.14.2,8.11.1")
    @Timeout(value = 15, unit = TimeUnit.MINUTES)
    fun `unintegrated projects automatically build and sign with their original wrapper`(gradleVersion: String, agpVersion: String) = runBlocking {
        val root = Path.of(System.getProperty("appshield.root"))
        val project = storage.resolve("原工程 $gradleVersion")
        Files.createDirectories(project.resolve("app/src/main/java/com/example/matrix"))
        Files.createDirectories(project.resolve("gradle/wrapper"))
        project.resolve("gradle/wrapper/gradle-wrapper.properties").writeText("distributionUrl=https\\://services.gradle.org/distributions/gradle-$gradleVersion-bin.zip\n")
        val kotlinDsl = gradleVersion == "8.2.1"
        val selectedVariant = if (gradleVersion == "7.5") "xiaomiRelease" else "release"
        val libraryModule = if (gradleVersion == "7.5") ":internal:rules" else ":rules"
        val minSdk = when (gradleVersion) { "7.5" -> 19; "7.6.3" -> 20; else -> 21 }
        val externalRoot = storage.resolve("共享库 $gradleVersion")
        val library = externalRoot.resolve("library")
        Files.createDirectories(library.resolve("src/main/java/com/example/matrix/lib"))
        externalRoot.resolve("common.gradle").writeText("ext.sharedNamespace = 'com.example.matrix.lib'\n")
        library.resolve("src/main/AndroidManifest.xml").writeText("<manifest/>")
        library.resolve("src/main/java/com/example/matrix/lib/Rules.java").writeText("package com.example.matrix.lib; public class Rules { public static String label() { return \"LIBRARY_PROTECTED_LITERAL\"; } }")
        project.resolve(if (kotlinDsl) "settings.gradle.kts" else "settings.gradle").writeText(if (kotlinDsl) """
            pluginManagement { repositories {
                if (System.getenv("APPSHIELD_MAVEN_MIRROR") == "true") {
                    maven("https://maven.aliyun.com/repository/google")
                    maven("https://maven.aliyun.com/repository/public")
                    maven("https://maven.aliyun.com/repository/gradle-plugin")
                }
                google(); mavenCentral(); gradlePluginPortal()
            } }
            dependencyResolutionManagement {
                repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
                repositories {
                    if (System.getenv("APPSHIELD_MAVEN_MIRROR") == "true") {
                        maven("https://maven.aliyun.com/repository/google")
                        maven("https://maven.aliyun.com/repository/public")
                    }
                    google(); mavenCentral()
                }
            }
            rootProject.name = "original-wrapper-fixture"
            include(":app", "$libraryModule")
            project("$libraryModule").projectDir = file("../${externalRoot.fileName}/library")
        """.trimIndent() else """
            pluginManagement { repositories {
                if (System.getenv('APPSHIELD_MAVEN_MIRROR') == 'true') {
                    maven { url 'https://maven.aliyun.com/repository/google' }
                    maven { url 'https://maven.aliyun.com/repository/public' }
                    maven { url 'https://maven.aliyun.com/repository/gradle-plugin' }
                }
                google(); mavenCentral(); gradlePluginPortal()
            } }
            dependencyResolutionManagement {
                repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
                repositories {
                    if (System.getenv('APPSHIELD_MAVEN_MIRROR') == 'true') {
                        maven { url 'https://maven.aliyun.com/repository/google' }
                        maven { url 'https://maven.aliyun.com/repository/public' }
                    }
                    google(); mavenCentral()
                }
            }
            rootProject.name = 'original-wrapper-fixture'
            include ':app', '$libraryModule'
            project('$libraryModule').projectDir = file('${library.toString().replace('\\', '/')}')
        """.trimIndent())
        project.resolve(if (kotlinDsl) "build.gradle.kts" else "build.gradle").writeText(if (kotlinDsl) """
            plugins {
                id("com.android.application") version "$agpVersion" apply false
                id("com.android.library") version "$agpVersion" apply false
                id("org.jetbrains.kotlin.android") version "1.9.22" apply false
            }
        """.trimIndent() else if (gradleVersion == "7.6.3") """
            buildscript {
                repositories {
                    if (System.getenv('APPSHIELD_MAVEN_MIRROR') == 'true') {
                        maven { url 'https://maven.aliyun.com/repository/google' }
                        maven { url 'https://maven.aliyun.com/repository/public' }
                    }
                    google(); mavenCentral()
                }
                dependencies { classpath 'com.android.tools.build:gradle:$agpVersion' }
            }
        """.trimIndent() else """
            plugins {
                id 'com.android.application' version '$agpVersion' apply false
                id 'com.android.library' version '$agpVersion' apply false
            }
        """.trimIndent())
        project.resolve("gradle.properties").writeText("org.gradle.jvmargs=-Xmx2g -Dfile.encoding=UTF-8\nandroid.useAndroidX=true\norg.gradle.configureondemand=true\norg.gradle.configuration-cache=true\n")
        project.resolve(if (kotlinDsl) "app/build.gradle.kts" else "app/build.gradle").writeText(if (kotlinDsl) """
            plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
            android {
                namespace = "com.example.matrix"
                compileSdk = 33
                buildToolsVersion = "35.0.0"
                defaultConfig { applicationId = "com.example.matrix"; minSdk = $minSdk; targetSdk = 33; versionCode = 1; versionName = "1.0" }
                buildTypes { getByName("release") { isMinifyEnabled = false } }
                kotlinOptions { jvmTarget = "1.8" }
            }
            dependencies { implementation(project("$libraryModule")) }
        """.trimIndent() else """
            apply plugin: 'com.android.application'
            android {
                namespace 'com.example.matrix'
                compileSdk 33
                buildToolsVersion '35.0.0'
                defaultConfig { applicationId 'com.example.matrix'; minSdk $minSdk; targetSdk 33; versionCode 1; versionName '1.0' }
                buildTypes { release { minifyEnabled false } }
                ${if (gradleVersion == "7.5") "flavorDimensions 'channel'; productFlavors { xiaomi { dimension 'channel' } }" else ""}
            }
            dependencies { implementation project('$libraryModule') }
        """.trimIndent())
        library.resolve("build.gradle").writeText("""
            apply plugin: 'com.android.library'
            ${if (kotlinDsl) "apply plugin: 'org.jetbrains.kotlin.android'" else ""}
            apply from: '../common.gradle'
            android {
                namespace sharedNamespace
                compileSdk 33
                buildToolsVersion '35.0.0'
                defaultConfig { minSdk $minSdk }
                ${if (kotlinDsl) "kotlinOptions { jvmTarget = '1.8' }" else ""}
            }
        """.trimIndent())
        if (kotlinDsl) {
            library.resolve("src/main/java/com/example/matrix/lib/KotlinKeys.kt").writeText("""
                package com.example.matrix.lib
                object KotlinKeys { const val isSwitchEnabled = "KOTLIN_CONST_VALUE" }
            """.trimIndent())
            project.resolve("app/src/main/java/com/example/matrix/KotlinConsumer.kt").writeText("""
                package com.example.matrix
                object KotlinConsumer { @JvmStatic fun label(): String = com.example.matrix.lib.KotlinKeys.isSwitchEnabled }
            """.trimIndent())
        }
        project.resolve("app/src/main/AndroidManifest.xml").writeText("<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"><application android:name=\"com.example.matrix.MatrixApplication\" android:label=\"Matrix\"/></manifest>")
        project.resolve("app/src/main/java/com/example/matrix/MatrixApplication.java").writeText("package com.example.matrix; public class MatrixApplication extends android.app.Application { public void onCreate() { super.onCreate(); android.util.Log.i(\"matrix\", \"MATRIX_PROTECTED_LITERAL\" + com.example.matrix.lib.Rules.label() + ${if (kotlinDsl) "KotlinConsumer.label() + " else ""}core(17)); } public static int core(int x) { int v = x; for (int i=0;i<8;i++) { v = (v * 31) ^ (v >>> 3); } return v; } }")
        val before = sourceFingerprint(project)
        val externalBefore = sourceFingerprint(externalRoot)
        val jdk = resolveProjectBuildJdk(project, detectedBuildJdkHome, true, gradleVersion)
        val keystore = storage.resolve("test.p12")
        val keytool = ProcessBuilder(jdk.resolve("bin/${executable("keytool")}").toString(), "-genkeypair", "-storetype", "PKCS12", "-keystore", keystore.toString(), "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2", "-dname", "CN=AppShield Matrix Test", "-storepass", "fixture-password", "-keypass", "fixture-password").redirectErrorStream(true).start()
        val keyOutput = keytool.inputStream.bufferedReader().readText()
        assertTrue(keytool.waitFor(30, TimeUnit.SECONDS), keyOutput)
        assertEquals(0, keytool.exitValue(), keyOutput)
        val settings = ProjectSettings(project = project.toString(), module = ":app", variant = selectedVariant, packages = "com.example.matrix", ownedModules = libraryModule,
            javaHome = jdk.toString(), gradleHome = "/invalid-legacy-global-gradle", keystore = keystore.toString(), alias = "fixture", promptInjection = true, methodVm = true, methodVmSelectors = "com.example.matrix.MatrixApplication#core(I)I")
        ShieldEngine(storage.resolve("client data")).use { engine ->
            engine.describe(settings)
            val inspected = withTimeout(180_000) { engine.state.first { !it.busy && (it.profile != null || it.error != null) } }
            assertNull(inspected.error, inspected.logs.joinToString("\n"))
            val profile = requireNotNull(inspected.profile)
            assertEquals(gradleVersion, profile.getValue("toolchain").jsonObject.getValue("gradle").jsonPrimitive.content)
            assertEquals(agpVersion, profile.getValue("toolchain").jsonObject.getValue("agp").jsonPrimitive.content)
            assertFalse(profile.getValue("modules").jsonArray.any { it.jsonObject.getValue("appShieldApplied").jsonPrimitive.boolean })
            val password = "fixture-password".toCharArray()
            requireNotNull(engine.build(settings, password)).join()
            password.fill('\u0000')
            val result = engine.state.value
            assertNull(result.error, result.logs.joinToString("\n"))
            assertTrue(result.outputs.isNotEmpty())
            result.outputs.forEach { apk ->
                ArtifactPipeline.verifyIntegrity(apk)
                assertTrue(ArtifactPipeline.verifyPromptInjection(apk, settings.promptInjectionText).getValue("markerPresent").jsonPrimitive.boolean)
                ZipFile(apk.toFile()).use { zip ->
                    val dex = zip.entries().asSequence().filter { it.name.matches(Regex("classes\\d*\\.dex")) }
                        .joinToString("") { zip.getInputStream(it).use { input -> input.readBytes().toString(Charsets.ISO_8859_1) } }
                    assertFalse(dex.contains("MATRIX_PROTECTED_LITERAL"))
                    assertFalse(dex.contains("LIBRARY_PROTECTED_LITERAL"))
                    if (kotlinDsl) assertFalse(dex.contains("KOTLIN_CONST_VALUE"))
                    assertTrue(dex.contains("Lcom/appshield/runtime/ShieldStartupProvider;"))
                }
            }
            assertEquals(before, sourceFingerprint(project))
            assertEquals(externalBefore, sourceFingerprint(externalRoot))
            assertFalse(project.resolve(".appshield-build.lock").exists())
            val job = requireNotNull(result.jobDirectory)
            assertFalse(job.resolve("workspace").exists())
            assertFalse(job.resolve("workspace-location.json").exists())
            val integration = reportJson.parseToJsonElement(job.resolve("diagnostics/auto-integration.json").readText()).jsonObject
            assertEquals(setOf(":app", libraryModule), integration.getValue("modules").jsonArray.map { it.jsonObject.getValue("path").jsonPrimitive.content }.toSet())
            if (gradleVersion == "7.5") {
                assertFalse(project.resolve("internal").exists())
                val workspace = reportJson.parseToJsonElement(job.resolve("diagnostics/workspace.json").readText()).jsonObject
                assertTrue(workspace.getValue("projectDirectories").jsonArray.single { it.jsonObject.getValue("path").jsonPrimitive.content == ":internal" }
                    .jsonObject.getValue("virtualParent").jsonPrimitive.boolean)
            }
            assertTrue(integration.getValue("modules").jsonArray.all { it.jsonObject.getValue("plugin").jsonPrimitive.content == "AUTOMATIC" })
            val snapshot = reportJson.parseToJsonElement(job.resolve("snapshot.json").readText()).jsonObject
            if (kotlinDsl) assertTrue(job.resolve("diagnostics/transformation-manifest.json").readText().contains("KOTLIN_COMPILE_TIME_CONSTANT"))
            assertEquals(selectedVariant, snapshot.getValue("moduleVariants").jsonObject.getValue(":app").jsonPrimitive.content)
            assertEquals("release", snapshot.getValue("moduleVariants").jsonObject.getValue(libraryModule).jsonPrimitive.content)
            val report = reportJson.parseToJsonElement(job.resolve("report.json").readText()).jsonObject
            assertEquals(gradleVersion, report.getValue("identity").jsonObject.getValue("toolchain").jsonObject.getValue("gradle").jsonPrimitive.content)
            val evidence = root.resolve("desktop-app/build/toolchain-evidence/$gradleVersion-agp-$agpVersion")
            Files.walk(job).use { paths -> paths.filter { it.isRegularFile() }.forEach { file ->
                val relative = job.relativize(file)
                if (relative.first().toString() in setOf("artifacts", "diagnostics") || relative.toString() in setOf("report.json", "report.md", "snapshot.json")) {
                    val target = evidence.resolve(relative)
                    Files.createDirectories(target.parent)
                    Files.copy(file, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                }
            } }
            println("AppShield toolchain evidence: $evidence")
            if (kotlinDsl) {
                val java = project.resolve("app/src/main/java/com/example/matrix/MatrixApplication.java")
                val validSource = java.readText()
                java.appendText("\ninvalid Java source for cleanup verification\n")
                val failureBaseline = sourceFingerprint(project)
                val failurePassword = "fixture-password".toCharArray()
                requireNotNull(engine.build(settings, failurePassword)).join()
                failurePassword.fill('\u0000')
                val failed = engine.state.value
                assertNotNull(failed.error)
                assertTrue(failed.logs.any { it.contains("compileReleaseJavaWithJavac") }, failed.logs.joinToString("\n"))
                assertFalse(requireNotNull(failed.jobDirectory).resolve("workspace").exists())
                assertFalse(requireNotNull(failed.jobDirectory).resolve("workspace-location.json").exists())
                assertEquals(failureBaseline, sourceFingerprint(project))
                java.writeText(validSource)
                project.resolve("app/build.gradle.kts").appendText("""

                    tasks.register("waitForCancellation") {
                        doLast { println("APPSHIELD_CANCELLATION_READY"); Thread.sleep(30000) }
                    }
                    tasks.matching { it.name == "appShieldPrepareRelease" }.configureEach { dependsOn("waitForCancellation") }
                """.trimIndent())
                val cancellationBaseline = sourceFingerprint(project)
                val cancellationPassword = "fixture-password".toCharArray()
                val cancelJob = requireNotNull(engine.build(settings, cancellationPassword))
                cancellationPassword.fill('\u0000')
                withTimeout(120_000) { engine.state.first { it.busy } }
                val ready = withTimeout(180_000) { engine.state.first { !it.busy || it.logs.any { line -> line.contains("APPSHIELD_CANCELLATION_READY") } } }
                assertTrue(ready.busy, ready.logs.joinToString("\n"))
                engine.cancel()
                withTimeout(120_000) { cancelJob.join() }
                val cancelled = engine.state.value
                assertNull(cancelled.error, cancelled.logs.joinToString("\n"))
                assertFalse(requireNotNull(cancelled.jobDirectory).resolve("workspace").exists())
                assertFalse(requireNotNull(cancelled.jobDirectory).resolve("workspace-location.json").exists())
                assertEquals(cancellationBaseline, sourceFingerprint(project))
                assertEquals(externalBefore, sourceFingerprint(externalRoot))
                atomicJson(evidence.resolve("lifecycle-checks.json"), buildJsonObject {
                    put("compileFailureCleaned", true); put("cancellationCleaned", true); put("sourceUnchanged", true)
                })
            }
        }
    }
}
