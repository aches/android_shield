package com.appshield.gradle

import org.gradle.api.GradleException
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class ShieldConfigurationTest {
    @TempDir lateinit var directory: File

    @Test fun `module variants bind owned libraries without changing the application variant`() {
        val snapshot = File(directory, "variants.json")
        val base = mapOf("schemaVersion" to 1, "taskId" to "variants", "projectDirectory" to directory.absolutePath,
            "applicationModule" to ":app", "variant" to "xiaomiRelease", "ownedModules" to listOf(":app", ":rules"))
        snapshot.writeText(shieldJson.toJson(base))
        assertTrue(ShieldConfiguration.read(snapshot).moduleVariants.isEmpty())
        snapshot.writeText(shieldJson.toJson(base + ("moduleVariants" to mapOf(":app" to "xiaomiRelease", ":rules" to "release"))))
        assertEquals("release", ShieldConfiguration.read(snapshot).moduleVariants[":rules"])
        for (invalid in listOf(mapOf(":other" to "release"), mapOf(":app" to "release"), mapOf(":rules" to "../release"), mapOf(":rules" to 12))) {
            snapshot.writeText(shieldJson.toJson(base + ("moduleVariants" to invalid)))
            assertThrows(GradleException::class.java) { ShieldConfiguration.read(snapshot) }
        }
    }

    @Test fun `VM selection defaults off and rejects ambiguous wildcard syntax`() {
        val snapshot = File(directory, "vm.json")
        for (selectors in listOf(listOf("*"), listOf("com.example.Core#mix(II)I"), listOf("com.example.core.*"), listOf("com.example.Core"))) {
            snapshot.writeText(shieldJson.toJson(mapOf("schemaVersion" to 1, "taskId" to "vm", "projectDirectory" to directory.absolutePath,
                "applicationModule" to ":app", "variant" to "release", "protection" to mapOf("methodVm" to mapOf("enabled" to true, "selectors" to selectors)))))
            val config = ShieldConfiguration.read(snapshot)
            assertTrue(config.methodVmEnabled); assertEquals(selectors, config.methodVmSelectors)
        }
        snapshot.writeText(snapshot.readText().replace("com.example.Core", "com.*.Core"))
        assertThrows(GradleException::class.java) { ShieldConfiguration.read(snapshot) }
    }

    @Test fun `snapshot digest binds exact bytes and compatibility rules keep reflection members`() {
        File(directory, "compatibility.json").writeText("""{"schemaVersion":1,"entries":[
            {"selector":"com.example.Model#name:Ljava/lang/String;","action":"KEEP_MEMBER","reason":"Reflective JSON field","testCaseIds":["json"]},
            {"selector":"com.example.Model#read(Ljava/lang/String;)I","action":"KEEP_NAME","reason":"Reflective method","testCaseIds":["reflect"]},
            {"selector":"com.example.Model#read*","action":"PRESERVE_STRING","reason":"Framework name lookup","testCaseIds":["reflect"]}
        ]}""")
        val snapshot = File(directory, "snapshot.json")
        snapshot.writeText(shieldJson.toJson(mapOf("schemaVersion" to 1, "taskId" to "configuration-test",
            "projectDirectory" to directory.absolutePath, "applicationModule" to ":app", "variant" to "release",
            "protection" to mapOf("includePackages" to listOf("com.example"), "compatibilityFile" to "compatibility.json"))))
        val config = ShieldConfiguration.read(snapshot)
        assertEquals(sha256(snapshot.readBytes()), config.configSha256)
        assertTrue(config.compatibilityRules.any { it.contains("java.lang.String name;") })
        assertTrue(config.compatibilityRules.any { it.contains("int read(java.lang.String);") })
        assertEquals(listOf("com.example.Model#read*"), config.preservedSelectors)
        snapshot.appendText("\n")
        assertNotEquals(config.configSha256, ShieldConfiguration.read(snapshot).configSha256)
    }

    @Test fun `unknown configuration fields fail with a stable error code`() {
        val snapshot = File(directory, "snapshot.json")
        snapshot.writeText("""{"schemaVersion":1,"taskId":"test","projectDirectory":"${directory.absolutePath}","applicationModule":":app","variant":"release","protection":{"strngs":false}}""")
        val failure = assertThrows(GradleException::class.java) { ShieldConfiguration.read(snapshot) }
        assertTrue(failure.message!!.startsWith("CONFIG_INVALID:"))
        assertTrue(failure.message!!.contains("strngs"))
    }

    @Test fun `prompt experiment is opt in and preserves the supplied text`() {
        val snapshot = File(directory, "snapshot.json")
        val text = "测试🙂\n\"quoted\" \\u000a"
        for (experiment in listOf(null, mapOf("enabled" to false), mapOf("enabled" to false, "text" to text), mapOf("enabled" to true, "text" to text))) {
            snapshot.writeText(shieldJson.toJson(mapOf("schemaVersion" to 1, "taskId" to "prompt-test",
                "projectDirectory" to directory.absolutePath, "applicationModule" to ":app", "variant" to "release",
                "protection" to if (experiment == null) emptyMap<String, Any>() else mapOf("promptInjection" to experiment))))
            assertEquals(if (experiment?.get("enabled") == true) text else null, ShieldConfiguration.read(snapshot).promptInjectionText)
        }
    }

    @Test fun `invalid prompt settings fail before compilation`() {
        val snapshot = File(directory, "snapshot.json")
        for (experiment in listOf(
            mapOf("enabled" to "true", "text" to "test"), mapOf("enabled" to true),
            mapOf("enabled" to true, "text" to "  "), mapOf("enabled" to true, "text" to "测".repeat(2731)),
            mapOf("enabled" to true, "text" to 42), mapOf("enabled" to false, "typo" to true),
        )) {
            snapshot.writeText(shieldJson.toJson(mapOf("schemaVersion" to 1, "taskId" to "prompt-invalid",
                "projectDirectory" to directory.absolutePath, "applicationModule" to ":app", "variant" to "release",
                "protection" to mapOf("promptInjection" to experiment))))
            assertTrue(assertThrows(GradleException::class.java) { ShieldConfiguration.read(snapshot) }.message!!.startsWith("CONFIG_INVALID:"))
        }
    }
}
