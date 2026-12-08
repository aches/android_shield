package com.appshield.desktop

import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class ArtifactPipelineTest {
    @TempDir lateinit var directory: Path

    @Test fun `VM runtime preserves original native ABI set and rejects missing implementations`() {
        val input = directory.resolve("vm-input.apk")
        ZipOutputStream(Files.newOutputStream(input)).use { zip ->
            for (name in listOf("classes.dex", "lib/armeabi-v7a/libbusiness.so") +
                listOf("armeabi-v7a", "arm64-v8a", "x86", "x86_64").map { "lib/$it/libappshield_vm.so" }) {
                zip.putNextEntry(ZipEntry(name)); zip.write(byteArrayOf(1, 2, 3)); zip.closeEntry()
            }
        }
        val identity = buildJsonObject { put("taskId", "vm"); put("configSha256", "a".repeat(64)); put("applicationId", "com.example.vm"); put("versionCode", 1) }
        val enabled = directory.resolve("enabled.apk")
        ArtifactPipeline.addIntegrity(input, enabled, identity, true)
        ZipFile(enabled.toFile()).use { zip ->
            assertNotNull(zip.getEntry("lib/armeabi-v7a/libappshield_vm.so"))
            assertNull(zip.getEntry("lib/arm64-v8a/libappshield_vm.so"))
            assertNotNull(zip.getEntry("lib/armeabi-v7a/libbusiness.so"))
        }
        ArtifactPipeline.verifyIntegrity(enabled)
        val disabled = directory.resolve("disabled.apk")
        ArtifactPipeline.addIntegrity(input, disabled, identity, false)
        ZipFile(disabled.toFile()).use { zip -> assertTrue(zip.entries().asSequence().none { it.name.endsWith("libappshield_vm.so") }) }
        val missing = directory.resolve("missing.apk")
        ZipOutputStream(Files.newOutputStream(missing)).use { zip ->
            zip.putNextEntry(ZipEntry("lib/armeabi/libbusiness.so")); zip.write(1); zip.closeEntry()
        }
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            ArtifactPipeline.addIntegrity(missing, directory.resolve("invalid.apk"), identity, true)
        }.message!!.contains("VM_ABI_UNSUPPORTED"))
    }

    @Test fun `integrity survives packaging and preserves native storage and code bytes`() {
        val input = directory.resolve("unsigned.apk")
        val dex = "test DEX bytes".toByteArray()
        val library = ByteArray(1024) { (it % 251).toByte() }
        ZipOutputStream(Files.newOutputStream(input)).use { out ->
            out.putNextEntry(ZipEntry("AndroidManifest.xml")); out.write("manifest-bytes".toByteArray()); out.closeEntry()
            out.putNextEntry(ZipEntry("classes.dex")); out.write(dex); out.closeEntry()
            out.putNextEntry(ZipEntry("lib/arm64-v8a/librules.so").apply { method = ZipEntry.STORED; size = library.size.toLong(); compressedSize = size; crc = CRC32().apply { update(library) }.value })
            out.write(library); out.closeEntry()
        }
        val output = directory.resolve("work/protected.apk")
        val identity = buildJsonObject { put("taskId", "test"); put("configSha256", "a".repeat(64)); put("applicationId", "com.example.test"); put("versionCode", 1) }
        val manifest = ArtifactPipeline.addIntegrity(input, output, identity)
        assertTrue(manifest.getValue("entries").jsonArray.any { it.jsonObject.getValue("path").jsonPrimitive.content == "AndroidManifest.xml" })
        assertEquals(manifest, ArtifactPipeline.verifyIntegrity(output))
        ZipFile(output.toFile()).use { zip ->
            assertEquals(ZipEntry.STORED, zip.getEntry("lib/arm64-v8a/librules.so").method)
            assertArrayEquals(dex, zip.getInputStream(zip.getEntry("classes.dex")).readBytes())
            assertArrayEquals(library, zip.getInputStream(zip.getEntry("lib/arm64-v8a/librules.so")).readBytes())
        }
        assertTrue(Files.exists(input))
    }

    @Test fun `tampered entry is rejected`() {
        val original = directory.resolve("input.apk")
        ZipOutputStream(Files.newOutputStream(original)).use { out -> out.putNextEntry(ZipEntry("classes.dex")); out.write(byteArrayOf(1, 2, 3)); out.closeEntry() }
        val protected = directory.resolve("staged.apk")
        ArtifactPipeline.addIntegrity(original, protected, buildJsonObject { put("taskId", "test"); put("configSha256", "a".repeat(64)); put("applicationId", "com.example"); put("versionCode", 1) })
        val tampered = directory.resolve("tampered.apk")
        ZipFile(protected.toFile()).use { zip -> ZipOutputStream(Files.newOutputStream(tampered)).use { out ->
            for (entry in zip.entries()) {
                out.putNextEntry(ZipEntry(entry.name))
                out.write(if (entry.name == "classes.dex") byteArrayOf(9, 2, 3) else zip.getInputStream(entry).use { it.readBytes() })
                out.closeEntry()
            }
        } }
        assertThrows(IllegalArgumentException::class.java) { ArtifactPipeline.verifyIntegrity(tampered) }
    }

    @Test fun `signed input and traversal entries are rejected`() {
        for (name in listOf("META-INF/CERT.RSA", "../classes.dex")) {
            val input = directory.resolve("${name.hashCode()}.apk")
            ZipOutputStream(Files.newOutputStream(input)).use { out -> out.putNextEntry(ZipEntry(name)); out.write(1); out.closeEntry() }
            assertThrows(IllegalArgumentException::class.java) { ArtifactPipeline.addIntegrity(input, directory.resolve("result.apk"), buildJsonObject { }) }
        }
    }

    @Test fun `fingerprint ignores outputs and changes for source edits`() {
        Files.createDirectories(directory.resolve("src"))
        val source = directory.resolve("src/规则.java")
        Files.writeString(source, "v1")
        val first = sourceFingerprint(directory)
        Files.createDirectories(directory.resolve("build")); Files.writeString(directory.resolve("build/output.apk"), "generated")
        assertEquals(first, sourceFingerprint(directory))
        Files.writeString(source, "v2")
        assertNotEquals(first, sourceFingerprint(directory))
    }

    @Test fun `project lock is exclusive and released`() {
        val path = directory.resolve("project.lock")
        FileChannelLock.acquire(path).use { assertThrows(Exception::class.java) { FileChannelLock.acquire(path) } }
        FileChannelLock.acquire(path).close()
    }

    @Test fun `prompt evidence requires the exact asset and modified UTF8 text in a dex entry`() {
        val text = "APPSHIELD_TEST 中文🙂\u0000\nend"
        val encoded = ByteArrayOutputStream().also { bytes -> DataOutputStream(bytes).use { it.writeUTF(text) } }.toByteArray()
        // This is a targeted byte-scan fixture; the opt-in Android tests cover actual R8 DEX output.
        val dexText = encoded.copyOfRange(2, encoded.size) + byteArrayOf(0)
        val descriptor = "Lcom/appshield/generated/ShieldAnalysisNotice;".toByteArray()
        for (case in listOf("valid", "missing-asset", "wrong-asset", "wrong-dex", "missing-class")) {
            val apk = directory.resolve("$case.apk")
            ZipOutputStream(Files.newOutputStream(apk)).use { out ->
                if (case != "missing-asset") {
                    out.putNextEntry(ZipEntry(ArtifactPipeline.PROMPT_ASSET_PATH))
                    out.write((if (case == "wrong-asset") "other text" else text).toByteArray(Charsets.UTF_8))
                    out.closeEntry()
                }
                out.putNextEntry(ZipEntry("classes2.dex"))
                if (case != "missing-class") out.write(descriptor)
                out.write(if (case == "wrong-dex") text.toByteArray(Charsets.UTF_8) + byteArrayOf(0) else dexText)
                out.closeEntry()
            }
            if (case == "valid") {
                val evidence = ArtifactPipeline.verifyPromptInjection(apk, text)
                assertTrue(evidence.getValue("markerPresent").jsonPrimitive.boolean)
                assertEquals(listOf(JsonPrimitive("classes2.dex")), evidence.getValue("dexEntries").jsonArray.toList())
                assertEquals("NOT_EVALUATED", evidence.getValue("markerRead").jsonPrimitive.content)
            } else assertThrows(IllegalArgumentException::class.java) { ArtifactPipeline.verifyPromptInjection(apk, text) }
        }
    }

    @Test fun `Walle signing block channel write preserves v2 v3 signature alignment and integrity`() {
        val sdk = Path.of(ProjectSettings().sdk)
        val buildTools = runCatching { findBuildTools(sdk) }.getOrNull() ?: return
        val unsigned = directory.resolve("unsigned-ch.apk")
        val library = ByteArray(4096) { (it % 251).toByte() }
        ZipOutputStream(Files.newOutputStream(unsigned)).use { out ->
            out.putNextEntry(ZipEntry("AndroidManifest.xml")); out.write("manifest".toByteArray()); out.closeEntry()
            out.putNextEntry(ZipEntry("classes.dex")); out.write("dex-bytes".toByteArray()); out.closeEntry()
            out.putNextEntry(ZipEntry("lib/arm64-v8a/libdemo.so").apply {
                method = ZipEntry.STORED; size = library.size.toLong(); compressedSize = size
                crc = CRC32().apply { update(library) }.value
            })
            out.write(library); out.closeEntry()
        }
        val protectedApk = directory.resolve("protected-ch.apk")
        val identity = buildJsonObject { put("taskId", "ch"); put("configSha256", "a".repeat(64)); put("applicationId", "com.example.ch"); put("versionCode", 1) }
        ArtifactPipeline.addIntegrity(unsigned, protectedApk, identity)
        val aligned = directory.resolve("aligned-ch.apk")
        assertEquals(0, ProcessBuilder(buildTools.resolve(executable("zipalign")).toString(), "-f", "-P", "16", "4", protectedApk.toString(), aligned.toString())
            .redirectErrorStream(true).start().waitFor())

        val ks = directory.resolve("ch.p12")
        val keytool = Path.of(detectedBuildJdkHome, "bin/${executable("keytool")}")
        assertEquals(0, ProcessBuilder(keytool.toString(), "-genkeypair", "-storetype", "PKCS12",
            "-keystore", ks.toString(), "-alias", "ch", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2",
            "-dname", "CN=Channel Test", "-storepass", "pass1234", "-keypass", "pass1234").redirectErrorStream(true).start().waitFor())
        val signed = directory.resolve("signed-ch.apk")
        assertEquals(0, ProcessBuilder(buildTools.resolve(executable("apksigner")).toString(), "sign",
            "--ks", ks.toString(), "--ks-key-alias", "ch", "--ks-pass", "pass:pass1234", "--key-pass", "pass:pass1234",
            "--min-sdk-version", "24", "--out", signed.toString(), aligned.toString()).redirectErrorStream(true).start().waitFor())
        assertNull(ArtifactPipeline.readChannel(signed))

        val xiaomi = directory.resolve("signed-xiaomi.apk")
        ArtifactPipeline.writeChannel(signed, xiaomi, "xiaomi")
        assertEquals("xiaomi", ArtifactPipeline.readChannel(xiaomi))

        // Rewriting a channel replaces the existing Walle block cleanly.
        val oppo = directory.resolve("signed-oppo.apk")
        ArtifactPipeline.writeChannel(xiaomi, oppo, "oppo")
        assertEquals("oppo", ArtifactPipeline.readChannel(oppo))

        for (apk in listOf(xiaomi, oppo)) {
            val verify = ProcessBuilder(buildTools.resolve(executable("apksigner")).toString(), "verify", "--verbose", "--min-sdk-version", "24", apk.toString())
                .redirectErrorStream(true).start()
            val out = verify.inputStream.bufferedReader().readText()
            assertEquals(0, verify.waitFor(), out)
            assertTrue(out.contains("Verified using v2 scheme (APK Signature Scheme v2): true"), out)
            assertTrue(out.contains("Verified using v3 scheme (APK Signature Scheme v3): true"), out)
            assertEquals(0, ProcessBuilder(buildTools.resolve(executable("zipalign")).toString(), "-c", "-P", "16", "4", apk.toString())
                .redirectErrorStream(true).start().waitFor())
            ArtifactPipeline.verifyIntegrity(apk)
        }
    }

    @Test fun `parseChannels deduplicates valid names and rejects traversal or invalid characters`() {
        assertEquals(listOf("xiaomi", "huawei_store", "oppo-1.0"), ArtifactPipeline.parseChannels(" xiaomi, huawei_store; oppo-1.0\nxiaomi "))
        assertEquals(emptyList<String>(), ArtifactPipeline.parseChannels("  , ; \n "))
        for (bad in listOf("../evil", "a/b", "bad channel", "chan\"quote", "a".repeat(65))) {
            assertThrows(IllegalArgumentException::class.java) { ArtifactPipeline.parseChannels(bad) }
        }
    }
}
