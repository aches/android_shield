package com.appshield.desktop

import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.*

class BuildJdkTest {
    @TempDir lateinit var directory: Path

    @Test fun `JDK bundle bin and quoted launcher paths resolve to the same build home`() {
        val bundle = directory.resolve("测试 JDK.jdk")
        val home = bundle.resolve("Contents/Home")
        Files.createDirectories(home.resolve("bin"))
        Files.writeString(home.resolve("bin/${executable("java")}"), "fixture")
        Files.writeString(home.resolve("bin/${executable("javac")}"), "fixture")
        Files.writeString(home.resolve("release"), "JAVA_VERSION=\"17.0.13\"\n")
        for (input in listOf(bundle.toString(), home.toString(), home.resolve("bin").toString(), " \"${home.resolve("bin/${executable("java")}")}\" ")) {
            assertEquals(home.toRealPath(), resolveBuildJdkHome(input))
        }
    }

    @Test fun `discovery skips a stripped runtime a JRE and an outdated JDK`() {
        val homes = listOf("stripped", "jre", "old", "complete").map { directory.resolve(it) }
        for ((index, home) in homes.withIndex()) {
            Files.createDirectories(home.resolve("bin"))
            if (index > 0) Files.writeString(home.resolve("bin/${executable("java")}"), "fixture")
            if (index > 1) Files.writeString(home.resolve("bin/${executable("javac")}"), "fixture")
            Files.writeString(home.resolve("release"), "JAVA_VERSION=\"${if (index == 2) "7.0.80" else "21.0.1"}\"\n")
        }
        assertEquals(homes.last().toRealPath().toString(), discoverBuildJdk(homes.map { it.toString() }, "fixture"))
        for (home in homes.dropLast(1)) {
            assertTrue(assertThrows(IllegalArgumentException::class.java) { resolveBuildJdkHome(home.toString()) }.message!!.contains(home.toString()))
        }
        assertTrue(assertThrows(IllegalArgumentException::class.java) { resolveBuildJdkHome("") }.message!!.contains("JDK"))
    }

    @Test fun `old saved application runtime is repaired without resetting project or experiment settings`() {
        val config = directory.resolve("config/project.json")
        atomicJson(config, buildJsonObject {
            put("project", "/existing/project"); put("module", ":demo")
            put("javaHome", directory.resolve("AppShield.app/Contents/runtime/Contents/Home").toString())
            put("promptInjection", true); put("promptInjectionText", "preserved custom notice")
        })
        ShieldEngine(directory).use { engine ->
            val settings = engine.loadSettings()
            assertEquals(resolveBuildJdkHome(detectedBuildJdkHome).toString(), settings.javaHome)
            assertEquals("/existing/project", settings.project)
            assertEquals(":demo", settings.module)
            assertTrue(settings.promptInjection)
            assertEquals("preserved custom notice", settings.promptInjectionText)
        }
    }

    @Test fun `Gradle runtime compatibility distinguishes old and new JDK combinations`() {
        assertTrue(jdkCanRunGradle(17, "7.6.3"))
        assertTrue(jdkCanRunGradle(17, "8.2.1"))
        assertFalse(jdkCanRunGradle(21, "7.6.3"))
        assertFalse(jdkCanRunGradle(21, "8.2.1"))
        assertTrue(jdkCanRunGradle(21, "8.13"))
        assertTrue(jdkCanRunGradle(11, "7.4"))
        assertFalse(jdkCanRunGradle(11, "9.0"))
        assertFalse(jdkCanRunGradle(17, "7.2"))
    }

    @Test fun `project JDK selection honors compatible project configuration and rejects manual mismatches`() {
        val home = directory.resolve("JDK 17")
        Files.createDirectories(home.resolve("bin"))
        Files.writeString(home.resolve("bin/${executable("java")}"), "fixture")
        Files.writeString(home.resolve("bin/${executable("javac")}"), "fixture")
        Files.writeString(home.resolve("release"), "JAVA_VERSION=\"17.0.13\"\n")
        val properties = java.util.Properties().apply { setProperty("org.gradle.java.home", home.toString()) }
        Files.newOutputStream(directory.resolve("gradle.properties")).use { properties.store(it, null) }
        assertEquals(home.toRealPath(), resolveProjectBuildJdk(directory, "/missing/old-jdk", true, "7.6.3"))
        assertEquals(home.toRealPath(), resolveProjectBuildJdk(directory, home.toString(), false, "8.2.1"))
        assertThrows(IllegalArgumentException::class.java) { resolveProjectBuildJdk(directory, home.toString(), false, "7.2") }
    }
}
