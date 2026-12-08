package com.appshield.desktop

import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.io.path.*

class ProjectWorkspaceTest {
    @TempDir lateinit var temporary: Path

    @Test fun `flavored application maps only to a unique compatible library variant`() {
        val application = reportJson.parseToJsonElement("""{"type":"APPLICATION","variants":[
            {"name":"xiaomiRelease","buildType":"release","flavors":[{"dimension":"channel","name":"xiaomi"}]}]}""").jsonObject
        val library = reportJson.parseToJsonElement("""{"type":"LIBRARY","variants":[
            {"name":"debug","buildType":"debug","flavors":[]},{"name":"release","buildType":"release","flavors":[]}]}""").jsonObject
        val settings = ProjectSettings(variant = "xiaomiRelease", ownedModules = ":rules")
        assertEquals(mapOf(":app" to "xiaomiRelease", ":rules" to "release"), resolveModuleVariants(mapOf(":app" to application, ":rules" to library), settings))
        for (invalid in listOf(
            """{"type":"LIBRARY","variants":[{"name":"release","buildType":"release","flavors":[]},{"name":"otherRelease","buildType":"release","flavors":[]}]}""",
            """{"type":"LIBRARY","variants":[{"name":"huaweiRelease","buildType":"release","flavors":[{"dimension":"channel","name":"huawei"}]}]}""",
            """{"type":"LIBRARY","variants":[{"name":"xiaomiRelease","buildType":"release","flavors":[{"dimension":"market","name":"xiaomi"}]}]}""",
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                resolveModuleVariants(mapOf(":app" to application, ":rules" to reportJson.parseToJsonElement(invalid).jsonObject), settings)
            }
        }
    }

    @Test fun `mirror preserves virtual grouping parents and external modules without touching sources`() {
        val source = temporary.resolve("source/app project")
        val external = temporary.resolve("source/TUIKit/core")
        Files.createDirectories(source.resolve("app/src/main"))
        Files.createDirectories(source.resolve("app/build"))
        Files.createDirectories(source.resolve(".git"))
        Files.createDirectories(source.resolve("empty"))
        Files.createDirectories(external.resolve("src"))
        source.resolve("settings.gradle.kts").writeText("project(\":internal:core\").projectDir = file(\"$external\")\n")
        source.resolve("app/build.gradle").writeText("// unchanged module configuration\n")
        source.resolve("app/build/generated.txt").writeText("must not be copied")
        source.resolve(".git/config").writeText("must not be copied")
        external.resolve("build.gradle").writeText("apply from: '../shared.gradle'\n")
        external.parent.resolve("shared.gradle").writeText("ext.label = 'shared script'\n")
        val business = source.resolve("app/src/main/Business.java")
        business.writeText("// business string contains $source\n")
        Files.createSymbolicLink(external.resolve("src/linked.java"), business)
        val rootBefore = sourceFingerprint(source)
        val externalBefore = sourceFingerprint(external.parent)
        val profile = buildJsonObject {
            put("projects", buildJsonArray {
                for ((name, path) in listOf(":" to source, ":app" to source.resolve("app"), ":internal" to source.resolve("internal"), ":internal:core" to external, ":empty" to source.resolve("empty"))) add(buildJsonObject {
                    put("path", name); put("directory", path.toString()); put("buildDirectory", path.resolve("build").toString())
                })
            })
            put("includedBuilds", JsonArray(emptyList())); put("externalInputs", JsonArray(emptyList()))
            put("modules", buildJsonArray { for ((name, type) in listOf(":app" to "APPLICATION", ":internal:core" to "LIBRARY")) add(buildJsonObject {
                put("path", name); put("type", type); put("appShieldApplied", false)
                put("variants", buildJsonArray { add(buildJsonObject { put("name", "release") }) })
            }) })
        }
        val bundle = temporary.resolve("bundle")
        Files.createDirectories(bundle)
        val runtime = bundle.resolve("runtime.aar")
        ZipOutputStream(Files.newOutputStream(runtime)).use { it.putNextEntry(ZipEntry("classes.jar")); it.write(byteArrayOf(1, 2, 3)); it.closeEntry() }
        val tools = AutoIntegrationTools(bundle, emptyList(), runtime)
        val settings = ProjectSettings(project = source.toString(), sdk = temporary.resolve("android sdk").toString(), ownedModules = ":internal:core")
        val job = temporary.resolve("jobs/id")
        Files.createDirectories(job)
        val workspace = ProjectWorkspace.create(source, profile, settings, job, tools) {}
        val coreCopy = workspace.project.parent.resolve("TUIKit/core")
        assertTrue(coreCopy.resolve("src/linked.java").isRegularFile())
        assertFalse(Files.isSymbolicLink(coreCopy.resolve("src/linked.java")))
        assertEquals(business.readText(), workspace.project.resolve("app/src/main/Business.java").readText())
        assertTrue(coreCopy.parent.resolve("shared.gradle").isRegularFile())
        assertEquals("project(\":internal:core\").projectDir = file(\"$coreCopy\")\n", workspace.project.resolve("settings.gradle.kts").readText())
        assertTrue(workspace.project.resolve("internal").isDirectory())
        assertTrue(workspace.project.resolve("empty").isDirectory())
        assertFalse(source.resolve("internal").exists())
        val manifest = reportJson.parseToJsonElement(workspace.manifest.readText()).jsonObject
        assertTrue(manifest.getValue("projectDirectories").jsonArray.single { it.jsonObject.getValue("path").jsonPrimitive.content == ":internal" }
            .jsonObject.getValue("virtualParent").jsonPrimitive.boolean)
        assertFalse(workspace.project.resolve("app/build").exists())
        assertFalse(workspace.project.resolve(".git").exists())
        workspace.verifySourceUnchanged()
        assertEquals(rootBefore, sourceFingerprint(source))
        assertEquals(externalBefore, sourceFingerprint(external.parent))
        Files.createDirectories(source.resolve("internal"))
        assertThrows(IllegalArgumentException::class.java) { workspace.verifySourceUnchanged() }
        Files.delete(source.resolve("internal"))
        external.parent.resolve("shared.gradle").appendText("// concurrent edit\n")
        assertThrows(IllegalArgumentException::class.java) { workspace.verifySourceUnchanged() }
        deleteWorkspace(workspace.directory)
        assertFalse(workspace.directory.exists())
        assertTrue(business.isRegularFile())
        assertTrue(external.resolve("src/linked.java").isRegularFile())
    }

    @Test fun `missing real Android modules and leaf projects produce an explicit error`() {
        val source = Files.createDirectories(temporary.resolve("project"))
        Files.createDirectories(source.resolve("app"))
        Files.createDirectories(source.resolve("real-child"))
        source.resolve("settings.gradle").writeText("rootProject.name = 'fixture'\n")
        for (missingAndroid in listOf(true, false)) {
            val profile = buildJsonObject {
                put("projects", buildJsonArray {
                    for ((module, path) in listOf(":" to source, ":app" to source.resolve("app"), ":missing" to source.resolve("missing"))) add(buildJsonObject {
                        put("path", module); put("directory", path.toString()); put("buildDirectory", path.resolve("build").toString())
                    })
                    if (missingAndroid) add(buildJsonObject {
                        put("path", ":missing:child"); put("directory", source.resolve("real-child").toString()); put("buildDirectory", source.resolve("real-child/build").toString())
                    })
                })
                put("modules", buildJsonArray {
                    add(buildJsonObject { put("path", ":app"); put("type", "APPLICATION") })
                    if (missingAndroid) add(buildJsonObject { put("path", ":missing"); put("type", "LIBRARY") })
                })
            }
            val job = Files.createDirectories(temporary.resolve("jobs/$missingAndroid"))
            try {
                val error = assertThrows(IllegalArgumentException::class.java) {
                    ProjectWorkspace.create(source, profile, ProjectSettings(), job, AutoIntegrationTools(temporary, emptyList(), temporary.resolve("unused.aar"))) {}
                }
                assertTrue(error.message!!.contains("模块 :missing 的工程目录不存在"), error.message)
                assertFalse(source.resolve("missing").exists())
            } finally { cleanupProjectWorkspace(job) }
        }
    }

    @Test fun `cleanup never follows a link outside the workspace`() {
        val outside = temporary.resolve("outside")
        Files.createDirectories(outside)
        outside.resolve("keep.txt").writeText("keep")
        val workspace = temporary.resolve("workspace")
        Files.createDirectories(workspace)
        Files.createSymbolicLink(workspace.resolve("external"), outside)
        deleteWorkspace(workspace)
        assertEquals("keep", outside.resolve("keep.txt").readText())
    }

    @Test fun `restart removes abandoned workspace for interrupted and terminal jobs`() {
        val storage = temporary.resolve("client")
        for (state in listOf("BUILDING", "FAILED", "CANCELLED", "PENDING_TESTS")) {
            val job = storage.resolve("jobs/$state")
            Files.createDirectories(job.resolve("workspace/source"))
            job.resolve("workspace/source/private.java").writeText("private input")
            atomicJson(job.resolve("state.json"), buildJsonObject { put("state", state) })
            job.resolve("report.md").writeText("preserve report")
        }
        ShieldEngine(storage).close()
        for (state in listOf("BUILDING", "FAILED", "CANCELLED", "PENDING_TESTS")) {
            val job = storage.resolve("jobs/$state")
            assertFalse(job.resolve("workspace").exists())
            assertEquals("preserve report", job.resolve("report.md").readText())
        }
        assertEquals("INTERRUPTED", reportJson.parseToJsonElement(storage.resolve("jobs/BUILDING/state.json").readText()).jsonObject.getValue("state").jsonPrimitive.content)
    }

    @Test fun `space-free external workspace is recovered and requires its owner token`() {
        val storage = temporary.resolve("Application Support/AppShield")
        val job = Files.createDirectories(storage.resolve("jobs/interrupted"))
        val directory = createWorkspaceDirectory(job)
        assertFalse(directory.toString().any { it.isWhitespace() })
        assertFalse(directory.startsWith(job.toRealPath()))
        directory.resolve("private.txt").writeText("private source")
        atomicJson(job.resolve("state.json"), buildJsonObject { put("state", "BUILDING") })
        ShieldEngine(storage).close()
        assertFalse(directory.exists())
        assertFalse(job.resolve("workspace-location.json").exists())
        val another = createWorkspaceDirectory(job)
        another.resolve(".appshield-owner").writeText("different owner")
        assertThrows(IllegalArgumentException::class.java) { cleanupProjectWorkspace(job) }
        assertTrue(another.exists())
        deleteWorkspace(another)
    }
}
