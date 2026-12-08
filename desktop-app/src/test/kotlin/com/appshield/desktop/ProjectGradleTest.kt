package com.appshield.desktop

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.*

class ProjectGradleTest {
    @TempDir lateinit var directory: Path

    private fun installation(home: Path, version: String = "8.13"): Path {
        Files.createDirectories(home.resolve("lib"))
        Files.createDirectories(home.resolve("bin"))
        Files.writeString(home.resolve("lib/gradle-core-$version.jar"), "fixture")
        Files.writeString(home.resolve("bin/gradle"), "fixture")
        Files.writeString(home.resolve("bin/gradle.bat"), "fixture")
        return home.toRealPath()
    }

    @Test fun `project wrapper overrides legacy manual configuration and is reread when changed`() {
        val wrapper = directory.resolve("gradle/wrapper/gradle-wrapper.properties")
        Files.createDirectories(wrapper.parent)
        wrapper.writeText("distributionUrl=https\\://example.invalid/gradle-8.13-bin.zip?mirror=one\n")
        val manual = installation(directory.resolve("manual"))
        val selected = resolveProjectGradle(directory, true, manual.toString(), directory.resolve("cache"))
        assertEquals("工程 Wrapper", selected.source)
        assertEquals("8.13", selected.version)
        assertEquals(wrapper, selected.wrapperFile)
        assertNull(selected.installation)
        for (version in listOf("7.4", "7.6.3", "8.2.1", "8.14.2", "9.1.0")) {
            wrapper.writeText("distributionUrl=https\\://example.invalid/gradle-$version-all.zip\n")
            val changed = resolveProjectGradle(directory, true, manual.toString(), directory.resolve("cache"))
            assertEquals(version, changed.version)
            assertNull(changed.installation)
        }
    }

    @Test fun `switching projects selects their own local installation before global fallback`() {
        val first = directory.resolve("first").createDirectories()
        val second = directory.resolve("second").createDirectories()
        val firstHome = installation(first.resolve(".tools/gradle-7.6.3"), "7.6.3")
        val secondHome = installation(second.resolve("tools/gradle-8.2.1"), "8.2.1")
        val configured = installation(directory.resolve("configured"))
        assertEquals(firstHome, resolveProjectGradle(first, true, configured.toString(), directory.resolve("cache")).installation)
        assertEquals(secondHome, resolveProjectGradle(second, true, configured.toString(), directory.resolve("cache")).installation)
    }

    @Test fun `projects without wrapper can reuse a completed local wrapper cache`() {
        val cache = directory.resolve("user-home")
        val incomplete = cache.resolve("wrapper/dists/gradle-8.13-bin/aaa")
        installation(incomplete.resolve("gradle-8.13"))
        val completed = cache.resolve("wrapper/dists/gradle-8.13-all/bbb")
        val home = installation(completed.resolve("gradle-8.13"))
        completed.resolve("gradle-8.13-all.zip.ok").writeText("")
        val selected = resolveProjectGradle(directory, true, "", cache)
        assertEquals("本机 Wrapper 缓存", selected.source)
        assertEquals(home, selected.installation)
        val other = cache.resolve("wrapper/dists/gradle-7.6.3-bin/ccc")
        installation(other.resolve("gradle-7.6.3"), "7.6.3")
        other.resolve("gradle-7.6.3-bin.zip.ok").writeText("")
        assertTrue(assertThrows(IllegalArgumentException::class.java) { resolveProjectGradle(directory, true, "", cache) }.message!!.contains("多个 Gradle"))
        other.resolve("gradle-7.6.3-bin.zip.ok").deleteExisting()
        completed.resolve("gradle-8.13-all.zip.ok").deleteExisting()
        assertThrows(IllegalArgumentException::class.java) { resolveProjectGradle(directory, true, "", cache) }
    }

    @Test fun `malformed wrapper cannot silently fall back to a configured installation`() {
        val wrapper = directory.resolve("gradle/wrapper/gradle-wrapper.properties")
        Files.createDirectories(wrapper.parent)
        val configured = installation(directory.resolve("configured"))
        for (content in listOf("", "distributionUrl=https\\://example.invalid/custom.zip\n")) {
            wrapper.writeText(content)
            assertThrows(IllegalArgumentException::class.java) { resolveProjectGradle(directory, true, configured.toString(), directory.resolve("cache")) }
        }
    }

    @Test fun `manual mode normalizes bin and launcher inputs independently of wrapper`() {
        val wrapper = directory.resolve("gradle/wrapper/gradle-wrapper.properties")
        Files.createDirectories(wrapper.parent)
        wrapper.writeText("distributionUrl=https\\://example.invalid/gradle-7.4-bin.zip\n")
        val home = installation(directory.resolve("本地 Gradle"), "8.2.1")
        val launcher = if (System.getProperty("os.name").startsWith("Windows")) "gradle.bat" else "gradle"
        for (input in listOf(home.toString(), home.resolve("bin").toString(), "\"${home.resolve("bin/$launcher")}\"")) {
            val selected = resolveProjectGradle(directory, false, input, directory.resolve("cache"))
            assertEquals(home, selected.installation)
            assertEquals("8.2.1", selected.version)
            assertNull(selected.wrapperFile)
        }
    }

    @Test fun `ambiguous project installations require an explicit version`() {
        installation(directory.resolve(".tools/gradle-7.6.3"), "7.6.3")
        installation(directory.resolve(".tools/gradle-8.2.1"), "8.2.1")
        assertTrue(assertThrows(IllegalArgumentException::class.java) { resolveProjectGradle(directory, true, "", directory.resolve("cache")) }.message!!.contains("多个 Gradle"))
    }
}
