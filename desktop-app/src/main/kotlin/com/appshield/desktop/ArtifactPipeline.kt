package com.appshield.desktop

import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.BufferedOutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import kotlin.io.path.name

internal val reportJson = Json { prettyPrint = true }

internal fun sha256(path: Path): String {
    val digest = MessageDigest.getInstance("SHA-256")
    Files.newInputStream(path).use { input ->
        val buffer = ByteArray(65536)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            digest.update(buffer, 0, count)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

/** Work only on unsigned, task-local copies. Alignment and signing happen afterwards. */
internal object ArtifactPipeline {
    const val MANIFEST_PATH = "assets/appshield/integrity-v1.json"
    const val PROMPT_ASSET_PATH = "assets/appshield/ai-analysis-notice.txt"
    const val WALLE_CHANNEL_BLOCK_ID = 0x71777777
    private val APK_SIG_BLOCK_MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)

    /** Targeted payload scan, including DEX's modified UTF-8 encoding for NUL and surrogate pairs. */
    fun verifyPromptInjection(apk: Path, text: String): JsonObject {
        val textBytes = text.toByteArray(Charsets.UTF_8)
        val modifiedUtf8 = ByteArrayOutputStream().also { bytes -> DataOutputStream(bytes).use { it.writeUTF(text) } }.toByteArray()
        val needle = (modifiedUtf8.copyOfRange(2, modifiedUtf8.size) + byteArrayOf(0)).toString(Charsets.ISO_8859_1)
        ZipFile(apk.toFile()).use { zip ->
            val asset = requireNotNull(zip.getEntry(PROMPT_ASSET_PATH)) { "实验 APK 缺少提示文本 asset" }
            require(zip.getInputStream(asset).use { it.readBytes() }.contentEquals(textBytes)) { "实验提示文本 asset 与配置不一致" }
            val dexEntries = zip.entries().asSequence().filter { it.name.matches(Regex("classes[0-9]*\\.dex")) }.filter { entry ->
                val bytes = zip.getInputStream(entry).use { it.readBytes() }.toString(Charsets.ISO_8859_1)
                bytes.contains(needle) && bytes.contains("Lcom/appshield/generated/ShieldAnalysisNotice;")
            }.map { it.name }.toList()
            require(dexEntries.isNotEmpty()) { "实验提示类或完整文本未在最终 DEX 中保留" }
            return buildJsonObject {
                put("enabled", true); put("markerPresent", true)
                put("textSha256", MessageDigest.getInstance("SHA-256").digest(textBytes).joinToString("") { "%02x".format(it) })
                put("assetPath", PROMPT_ASSET_PATH)
                put("className", "com.appshield.generated.ShieldAnalysisNotice")
                put("dexEntries", buildJsonArray { dexEntries.forEach { add(it) } })
                put("markerRead", "NOT_EVALUATED"); put("effectiveness", "NOT_EVALUATED")
            }
        }
    }

    fun addIntegrity(input: Path, output: Path, identity: JsonObject, methodVmEnabled: Boolean = false): JsonObject {
        require(input.toAbsolutePath().normalize() != output.toAbsolutePath().normalize()) { "输入输出 APK 必须分开保存" }
        val hashes = mutableListOf<JsonObject>()
        ZipFile(input.toFile()).use { zip ->
            val allEntries = zip.entries().asSequence().toList()
            require(allEntries.map { it.name }.distinct().size == allEntries.size) { "APK 包含重复 ZIP 条目" }
            val vmLibraries = allEntries.filter { it.name.matches(Regex("lib/[^/]+/libappshield_vm\\.so")) }
            val originalAbis = allEntries.filter { it.name.startsWith("lib/") && it.name.endsWith(".so") && it !in vmLibraries }
                .map { it.name.split('/')[1] }.toSet()
            val vmAbis = vmLibraries.map { it.name.split('/')[1] }.toSet()
            if (methodVmEnabled) require(vmAbis.isNotEmpty() && vmAbis.containsAll(originalAbis)) {
                "VM_ABI_UNSUPPORTED: VM runtime missing for original APK ABIs: ${originalAbis - vmAbis}"
            }
            // Adding a native runtime must not make a 32-bit application's package look 64-bit capable.
            val entries = allEntries.filter { it !in vmLibraries || (methodVmEnabled &&
                (originalAbis.isEmpty() || it.name.split('/')[1] in originalAbis)) }
            for (entry in entries) {
                require(!entry.name.startsWith("/") && '\\' !in entry.name && entry.name.split('/').none { it == ".." }) { "APK 条目路径非法：${entry.name}" }
                require(!entry.name.matches(Regex("(?i)META-INF/[^/]+\\.(SF|RSA|DSA|EC)"))) { "构建输入须为未签名 APK" }
                if (entry.isDirectory || entry.name == MANIFEST_PATH) continue
                if (entry.name == "AndroidManifest.xml" || entry.name.matches(Regex("classes[0-9]*\\.dex")) || entry.name.startsWith("lib/") || entry.name.startsWith("assets/")) {
                    val digest = MessageDigest.getInstance("SHA-256")
                    var size = 0L
                    zip.getInputStream(entry).use { stream ->
                        val buffer = ByteArray(65536)
                        while (true) {
                            val count = stream.read(buffer)
                            if (count < 0) break
                            size += count
                            require(size <= 512L * 1024 * 1024) { "完整性条目超过大小限制：${entry.name}" }
                            digest.update(buffer, 0, count)
                        }
                    }
                    hashes += buildJsonObject {
                        put("path", entry.name)
                        put("size", size)
                        put("sha256", digest.digest().joinToString("") { "%02x".format(it) })
                    }
                }
            }
            require(hashes.isNotEmpty()) { "APK 没有可验证的代码或资源" }
            val manifest = buildJsonObject {
                put("schemaVersion", 1)
                for (key in listOf("taskId", "applicationId", "versionCode", "configSha256")) put(key, requireNotNull(identity[key]) { "缺少身份字段 $key" })
                put("entries", JsonArray(hashes.sortedBy { it.getValue("path").jsonPrimitive.content }))
            }
            Files.createDirectories(output.parent)
            ZipOutputStream(BufferedOutputStream(Files.newOutputStream(output))).use { target ->
                for (entry in entries) {
                    if (entry.name == MANIFEST_PATH) continue
                    val copy = ZipEntry(entry.name).apply {
                        method = entry.method
                        time = entry.time
                        if (method == ZipEntry.STORED) { size = entry.size; compressedSize = entry.size; crc = entry.crc }
                    }
                    target.putNextEntry(copy)
                    if (!entry.isDirectory) zip.getInputStream(entry).use { it.copyTo(target, 65536) }
                    target.closeEntry()
                }
                target.putNextEntry(ZipEntry(MANIFEST_PATH))
                target.write(reportJson.encodeToString(JsonObject.serializer(), manifest).toByteArray(Charsets.UTF_8))
                target.closeEntry()
            }
            return manifest
        }
    }

    fun verifyIntegrity(apk: Path): JsonObject {
        ZipFile(apk.toFile()).use { zip ->
            val all = zip.entries().asSequence().toList()
            require(all.map { it.name }.distinct().size == all.size) { "APK 包含重复 ZIP 条目" }
            val manifestEntry = requireNotNull(zip.getEntry(MANIFEST_PATH)) { "APK 缺少完整性清单" }
            val manifest = zip.getInputStream(manifestEntry).bufferedReader().use { reportJson.parseToJsonElement(it.readText()).jsonObject }
            val entries = manifest.getValue("entries").jsonArray
            require(entries.isNotEmpty()) { "完整性清单为空" }
            require(entries.map { it.jsonObject.getValue("path") }.distinct().size == entries.size) { "完整性清单包含重复条目" }
            for (record in entries) {
                val obj = record.jsonObject
                val name = obj.getValue("path").jsonPrimitive.content
                val entry = requireNotNull(zip.getEntry(name)) { "APK 缺少条目：$name" }
                val digest = MessageDigest.getInstance("SHA-256")
                var size = 0L
                zip.getInputStream(entry).use { stream ->
                    val buffer = ByteArray(65536)
                    while (true) {
                        val count = stream.read(buffer)
                        if (count < 0) break
                        size += count
                        digest.update(buffer, 0, count)
                    }
                }
                require(size == obj.getValue("size").jsonPrimitive.long) { "条目长度不匹配：$name" }
                require(digest.digest().joinToString("") { "%02x".format(it) } == obj.getValue("sha256").jsonPrimitive.content) { "条目哈希不匹配：$name" }
            }
            return manifest
        }
    }

    /** Parses a comma/newline/semicolon-separated Walle channel list and rejects unsafe names. */
    fun parseChannels(raw: String): List<String> {
        val channels = raw.split(',', ';', '\n', '\r').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        for (channel in channels) {
            require(channel.matches(Regex("[A-Za-z0-9._-]{1,64}"))) {
                "渠道标识仅允许 1-64 位字母、数字、点、下划线或连字符：$channel"
            }
        }
        return channels
    }

    /** Writes a Walle-compatible channel block into a v2/v3-signed APK without touching ZIP entries or signatures. */
    fun writeChannel(signedApk: Path, outputApk: Path, channel: String) {
        require(signedApk.toAbsolutePath().normalize() != outputApk.toAbsolutePath().normalize()) { "输入输出 APK 必须分开保存" }
        require(channel.isNotBlank() && channel.length <= 128 && channel.none { it.isISOControl() }) { "渠道标识非法" }
        RandomAccessFile(signedApk.toFile(), "r").use { raf ->
            val fileSize = raf.length()
            val (eocdOffset, cdSize, cdOffset) = locateEocd(raf, fileSize)
            val (sigBlockOffset, pairs) = readSigningBlock(raf, cdOffset)
            val payload = buildJsonObject { put("channel", channel) }.toString().toByteArray(Charsets.UTF_8)
            val updatedPairs = pairs.filter { it.first != WALLE_CHANNEL_BLOCK_ID } + (WALLE_CHANNEL_BLOCK_ID to payload)
            var pairsBytes = 0L
            for ((_, value) in updatedPairs) pairsBytes += 8L + 4L + value.size
            val newBlockSize = pairsBytes + 8L + 16L
            val newCdOffset = sigBlockOffset + 8L + newBlockSize
            require(newCdOffset <= 0xFFFF_FFFFL) { "APK 超过 ZIP32 中央目录偏移上限" }

            Files.createDirectories(outputApk.parent)
            BufferedOutputStream(Files.newOutputStream(outputApk)).use { out ->
                copyRange(raf, 0L, sigBlockOffset, out)
                val header = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(newBlockSize).array()
                out.write(header)
                for ((id, value) in updatedPairs) {
                    val pairHeader = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN)
                        .putLong(4L + value.size).putInt(id).array()
                    out.write(pairHeader)
                    out.write(value)
                }
                out.write(header)
                out.write(APK_SIG_BLOCK_MAGIC)
                copyRange(raf, cdOffset, cdSize, out)
                val eocdLen = (fileSize - eocdOffset).toInt()
                val eocd = ByteArray(eocdLen)
                raf.seek(eocdOffset)
                raf.readFully(eocd)
                ByteBuffer.wrap(eocd).order(ByteOrder.LITTLE_ENDIAN).putInt(16, newCdOffset.toInt())
                out.write(eocd)
            }
        }
    }

    /** Reads a Walle-compatible channel string from an APK Signing Block, or returns null when absent. */
    fun readChannel(apk: Path): String? {
        return runCatching {
            RandomAccessFile(apk.toFile(), "r").use { raf ->
                val (_, _, cdOffset) = locateEocd(raf, raf.length())
                val (_, pairs) = readSigningBlock(raf, cdOffset)
                val raw = pairs.firstOrNull { it.first == WALLE_CHANNEL_BLOCK_ID }?.second ?: return null
                reportJson.parseToJsonElement(raw.toString(Charsets.UTF_8)).jsonObject["channel"]?.jsonPrimitive?.content
            }
        }.getOrNull()
    }

    private fun locateEocd(raf: RandomAccessFile, fileSize: Long): Triple<Long, Long, Long> {
        require(fileSize >= 22) { "APK 文件过小，缺少 ZIP EOCD" }
        val maxSearch = minOf(fileSize, 65535L + 22L).toInt()
        val tail = ByteArray(maxSearch)
        val tailStart = fileSize - maxSearch
        raf.seek(tailStart)
        raf.readFully(tail)
        val buf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        for (i in maxSearch - 22 downTo 0) {
            if (buf.getInt(i) == 0x06054b50) {
                val commentLen = buf.getShort(i + 20).toInt() and 0xffff
                if (i + 22 + commentLen == maxSearch) {
                    val cdSize = buf.getInt(i + 12).toLong() and 0xFFFF_FFFFL
                    val cdOffset = buf.getInt(i + 16).toLong() and 0xFFFF_FFFFL
                    require(cdOffset + cdSize == tailStart + i) { "APK 中央目录偏移不一致" }
                    return Triple(tailStart + i, cdSize, cdOffset)
                }
            }
        }
        error("APK 缺少有效的 ZIP EOCD")
    }

    private fun readSigningBlock(raf: RandomAccessFile, cdOffset: Long): Pair<Long, List<Pair<Int, ByteArray>>> {
        require(cdOffset >= 32) { "APK 缺少 v2/v3 Signing Block" }
        val footer = ByteArray(24)
        raf.seek(cdOffset - 24)
        raf.readFully(footer)
        require(footer.copyOfRange(8, 24).contentEquals(APK_SIG_BLOCK_MAGIC)) { "APK 缺少 v2/v3 Signing Block 魔数" }
        val blockSize = ByteBuffer.wrap(footer, 0, 8).order(ByteOrder.LITTLE_ENDIAN).long
        require(blockSize in 24L..(cdOffset - 8L)) { "APK Signing Block 长度非法" }
        val sigBlockOffset = cdOffset - blockSize - 8L
        val header = ByteArray(8)
        raf.seek(sigBlockOffset)
        raf.readFully(header)
        require(ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).long == blockSize) { "APK Signing Block 头尾长度不匹配" }
        val pairsLen = (blockSize - 24L).toInt()
        val pairsBytes = ByteArray(pairsLen)
        raf.readFully(pairsBytes)
        val buf = ByteBuffer.wrap(pairsBytes).order(ByteOrder.LITTLE_ENDIAN)
        val pairs = mutableListOf<Pair<Int, ByteArray>>()
        while (buf.hasRemaining()) {
            val len = buf.long
            require(len in 4L..buf.remaining().toLong()) { "APK Signing Block 条目长度非法" }
            val id = buf.int
            val value = ByteArray((len - 4L).toInt())
            buf.get(value)
            pairs += id to value
        }
        return sigBlockOffset to pairs
    }

    private fun copyRange(raf: RandomAccessFile, offset: Long, length: Long, out: BufferedOutputStream) {
        raf.seek(offset)
        val buffer = ByteArray(65536)
        var remaining = length
        while (remaining > 0) {
            val read = raf.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
            require(read > 0) { "读取 APK 数据意外结束" }
            out.write(buffer, 0, read)
            remaining -= read
        }
    }
}
