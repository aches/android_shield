package com.appshield.gradle

import com.google.gson.JsonParser
import org.gradle.testkit.runner.GradleRunner
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.zip.ZipFile
import java.util.Properties
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource

/** Opt-in test uses the installed SDK and resolved AGP rather than mocking Android variants. */
@EnabledIfEnvironmentVariable(named = "APPSHIELD_ANDROID_TESTS", matches = "true")
class AndroidPluginFunctionalTest {
    @TempDir lateinit var directory: File

    @ParameterizedTest(name = "Gradle {0} with AGP {1}")
    @CsvSource("7.4,7.3.1", "7.6.3,7.3.1", "8.2.1,8.2.1", "8.13,8.11.1", "8.14.2,8.11.1")
    fun `real flavored release is unsigned contains mapping and writes actual APK index`(gradleVersion: String, agpVersion: String) {
        val sdk = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT") ?: error("ANDROID_HOME is required")
        val root = File(System.getProperty("appshield.root"))
        val metadata = Properties().apply { AndroidPluginFunctionalTest::class.java.getResourceAsStream("/plugin-under-test-metadata.properties").use { load(requireNotNull(it)) } }
        val pluginClasspath = metadata.getProperty("implementation-classpath").split(File.pathSeparator).map(::File) +
            System.getProperty("appshield.test.agp.$agpVersion").split(File.pathSeparator).map(::File)
        File(directory, "settings.gradle.kts").writeText("""
            pluginManagement { repositories {
              if (System.getenv("APPSHIELD_MAVEN_MIRROR") == "true") {
                maven("https://maven.aliyun.com/repository/google")
                maven("https://maven.aliyun.com/repository/public")
                maven("https://maven.aliyun.com/repository/gradle-plugin")
              }
              google(); mavenCentral(); gradlePluginPortal()
            } }
            dependencyResolutionManagement { repositories {
              if (System.getenv("APPSHIELD_MAVEN_MIRROR") == "true") {
                maven("https://maven.aliyun.com/repository/google")
                maven("https://maven.aliyun.com/repository/public")
              }
              google(); mavenCentral()
            } }
            rootProject.name = "testkit-android"
            include(":app")
        """.trimIndent())
        File(directory, "local.properties").writeText("sdk.dir=${sdk.replace("\\", "\\\\")}\n")
        File(directory, "app/src/main").mkdirs()
        File(directory, "app/src/main/AndroidManifest.xml").writeText("<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"><application android:label=\"Fixture\"/></manifest>")
        File(directory, "app/build.gradle.kts").writeText("""
            plugins { id("com.android.application"); id("com.appshield.android") }
            android {
              namespace = "com.example.fixture"; compileSdk = 33; buildToolsVersion = "35.0.0"
              defaultConfig { applicationId = "com.example.fixture"; minSdk = 21; versionCode = 4 }
              compileOptions { sourceCompatibility = JavaVersion.VERSION_1_8; targetCompatibility = JavaVersion.VERSION_1_8 }
              flavorDimensions += "channel"
              productFlavors { create("prod") { dimension = "channel"; signingConfig = signingConfigs.getByName("debug") } }
            }
        """.trimIndent())
        val runtimeSources = File(root, "shield-runtime/src/main/java")
        runtimeSources.walkTopDown().filter { it.isFile && it.extension == "java" }.forEach { source ->
            source.copyTo(File(directory, "app/src/main/java/${source.relativeTo(runtimeSources).path}").apply { parentFile.mkdirs() })
        }
        File(directory, "app/src/main/AndroidManifest.xml").writeText("<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"><application android:name=\"com.example.fixture.FixtureApplication\" android:label=\"Fixture\"/></manifest>")
        File(directory, "app/src/main/java/com/example/fixture/FixtureApplication.java").apply {
            parentFile.mkdirs()
            writeText("package com.example.fixture; public class FixtureApplication extends android.app.Application { public void onCreate() { super.onCreate(); android.util.Log.i(\"fixture\", secret()); } public static String secret() { return \"APPSHIELD_MATRIX_SECRET\"; } }")
        }
        val job = File(directory, "job").apply { mkdirs() }
        val snapshot = File(job, "snapshot.json")
        val notice = "APPSHIELD_TEST_NOTICE 中文🙂\n\"quoted\" \\u000a\u0000end"
        snapshot.writeText(shieldJson.toJson(mapOf("schemaVersion" to 1, "taskId" to "testkit-001",
            "projectDirectory" to directory.absolutePath, "applicationModule" to ":app", "variant" to "prodRelease",
            "ownedModules" to listOf(":app"), "protection" to mapOf("includePackages" to listOf("com.example.fixture"),
                "promptInjection" to mapOf("enabled" to true, "text" to notice)))))
        val result = GradleRunner.create().withProjectDir(directory).withGradleVersion(gradleVersion).withPluginClasspath(pluginClasspath)
            .withArguments(":app:appShieldBuildProdRelease", "-Pappshield.taskFile=${snapshot.absolutePath}",
                "--gradle-user-home", System.getenv("GRADLE_USER_HOME") ?: File(System.getProperty("user.home"), ".gradle").absolutePath,
                "--stacktrace").build()
        assertTrue(result.output.contains("AppShield unsigned build index"))
        val index = JsonParser.parseString(File(job, "build-index.json").readText()).asJsonObject
        assertEquals("testkit-001", index["taskId"].asString)
        assertEquals(sha256(snapshot.readBytes()), index["configSha256"].asString)
        assertTrue(File(index["mappingPath"].asString).isFile)
        assertEquals(gradleVersion, index.getAsJsonObject("toolchain")["gradle"].asString)
        assertEquals(agpVersion, index.getAsJsonObject("toolchain")["agp"].asString)
        assertTrue(File(index["transformationManifestPath"].asString).readText().contains("ENCRYPTED"))
        val apk = File(index.getAsJsonArray("outputs")[0].asJsonObject["path"].asString)
        assertTrue(apk.isFile)
        assertTrue(apk.canonicalPath.startsWith(File(job, "work").canonicalPath))
        assertFalse(File(directory, "app/build").exists())
        val encoded = ByteArrayOutputStream().also { bytes -> DataOutputStream(bytes).use { it.writeUTF(notice) } }.toByteArray()
        ZipFile(apk).use { zip ->
            assertArrayEquals(notice.toByteArray(Charsets.UTF_8), zip.getInputStream(zip.getEntry("assets/appshield/ai-analysis-notice.txt")).use { it.readBytes() })
            val dex = zip.entries().asSequence().filter { it.name.matches(Regex("classes[0-9]*\\.dex")) }
                .map { zip.getInputStream(it).use { input -> input.readBytes() }.toString(Charsets.ISO_8859_1) }.toList()
            assertTrue(dex.any { it.contains("Lcom/appshield/generated/ShieldAnalysisNotice;") && it.contains(encoded.copyOfRange(2, encoded.size).toString(Charsets.ISO_8859_1)) })
            assertTrue(dex.none { it.contains("APPSHIELD_MATRIX_SECRET") })
        }
        assertTrue(index.getAsJsonObject("promptInjection")["enabled"].asBoolean)

        // A second build without the option must not inherit generated notices from the enabled build.
        val baselineJob = File(directory, "baseline").apply { mkdirs() }
        val baselineSnapshot = File(baselineJob, "snapshot.json")
        val baselineConfig = JsonParser.parseString(snapshot.readText()).asJsonObject
        baselineConfig.addProperty("taskId", "testkit-baseline")
        baselineConfig.getAsJsonObject("protection").remove("promptInjection")
        baselineSnapshot.writeText(shieldJson.toJson(baselineConfig))
        GradleRunner.create().withProjectDir(directory).withGradleVersion(gradleVersion).withPluginClasspath(pluginClasspath)
            .withArguments(":app:appShieldBuildProdRelease", "-Pappshield.taskFile=${baselineSnapshot.absolutePath}",
                "--gradle-user-home", System.getenv("GRADLE_USER_HOME") ?: File(System.getProperty("user.home"), ".gradle").absolutePath,
                "--stacktrace").build()
        val baselineIndex = JsonParser.parseString(File(baselineJob, "build-index.json").readText()).asJsonObject
        assertFalse(baselineIndex.getAsJsonObject("promptInjection")["enabled"].asBoolean)
        ZipFile(File(baselineIndex.getAsJsonArray("outputs")[0].asJsonObject["path"].asString)).use { zip ->
            assertNull(zip.getEntry("assets/appshield/ai-analysis-notice.txt"))
            for (entry in zip.entries().asSequence().filter { it.name.matches(Regex("classes[0-9]*\\.dex")) }) {
                assertFalse(zip.getInputStream(entry).use { it.readBytes() }.toString(Charsets.ISO_8859_1).contains("Lcom/appshield/generated/ShieldAnalysisNotice;"))
            }
        }
    }
}
