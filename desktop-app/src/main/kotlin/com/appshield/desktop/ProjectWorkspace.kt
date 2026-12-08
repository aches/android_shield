package com.appshield.desktop

import kotlinx.serialization.json.*
import java.nio.file.*
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.AclFileAttributeView
import java.nio.file.attribute.AclEntry
import java.nio.file.attribute.AclEntryPermission
import java.nio.file.attribute.AclEntryType
import java.security.MessageDigest
import java.util.EnumSet
import java.util.Properties
import java.util.UUID
import java.util.zip.ZipFile
import kotlin.io.path.*

internal data class AutoIntegrationTools(val directory: Path, val pluginClasspath: List<Path>, val runtime: Path) {
    companion object {
        fun locate(): AutoIntegrationTools {
            val candidates = listOfNotNull(
                System.getProperty("appshield.tools")?.let { Path.of(it) },
                System.getProperty("compose.application.resources.dir")?.let { Path.of(it, "AppShieldTools") },
                Path.of(System.getProperty("user.dir"), "desktop-app/build/bundle-resources/common/AppShieldTools"),
            )
            val directory = candidates.firstOrNull { it.resolve("plugin/shield-gradle-plugin-0.1.0.jar").isRegularFile() }
                ?: error("客户端缺少自动接入工具，请重新安装完整 AppShield 安装包")
            val runtime = directory.resolve("maven/com/appshield/shield-runtime/0.1.0/shield-runtime-0.1.0.aar")
            require(runtime.isRegularFile()) { "客户端缺少加固运行库：$runtime" }
            val classpath = Files.list(directory.resolve("plugin")).use { files -> files.filter { it.isRegularFile() && it.extension == "jar" }.sorted().toList() }
            return AutoIntegrationTools(directory.toAbsolutePath().normalize(), classpath, runtime)
        }
    }
}

/** Resolve only unambiguous build-type/flavor matches; never silently omit an owned library. */
internal fun resolveModuleVariants(modules: Map<String, JsonObject>, settings: ProjectSettings): Map<String, String> {
    val application = requireNotNull(modules[settings.module]) { "找不到所选保护模块：${settings.module}" }
    require(application.getValue("type").jsonPrimitive.content == "APPLICATION") { "保护模块类型不匹配：${settings.module}" }
    val selected = requireNotNull(application.getValue("variants").jsonArray.map { it.jsonObject }
        .singleOrNull { it.getValue("name").jsonPrimitive.content == settings.variant }) { "应用没有 ${settings.variant} Variant" }
    val flavors = selected["flavors"]?.jsonArray.orEmpty().associate {
        it.jsonObject.getValue("dimension").jsonPrimitive.content to it.jsonObject.getValue("name").jsonPrimitive.content
    }
    val targets = (listOf(settings.module) + settings.ownedModules.split(',').map { it.trim() }.filter { it.isNotEmpty() }).distinct()
    return targets.associateWith { target ->
        val module = requireNotNull(modules[target]) { "找不到所选保护模块：$target" }
        require(module.getValue("type").jsonPrimitive.content == if (target == settings.module) "APPLICATION" else "LIBRARY") { "保护模块类型不匹配：$target" }
        val variants = module.getValue("variants").jsonArray.map { it.jsonObject }
        val compatible = variants.filter { variant ->
            if (selected["buildType"] == null || variant["buildType"] == null) {
                variant.getValue("name").jsonPrimitive.content == settings.variant
            } else variant["buildType"] == selected["buildType"] &&
                (variant.getValue("name").jsonPrimitive.content == settings.variant || variant["flavors"] != null) &&
                variant["flavors"]?.jsonArray.orEmpty().all { flavor ->
                    val value = flavor.jsonObject
                    flavors[value.getValue("dimension").jsonPrimitive.content] == value.getValue("name").jsonPrimitive.content
                }
        }
        val chosen = compatible.singleOrNull { it.getValue("name").jsonPrimitive.content == settings.variant } ?: compatible.singleOrNull()
        require(chosen != null) { "模块 $target 无法唯一匹配 ${settings.variant}：${compatible.map { it.getValue("name").jsonPrimitive.content }}；请检查渠道维度或显式回退配置" }
        chosen.getValue("name").jsonPrimitive.content
    }
}

/** A materialized mirror: no hard links or symlinks point builds back at the selected source tree. */
internal class ProjectWorkspace private constructor(
    val directory: Path,
    val project: Path,
    val roots: List<Path>,
    private val excludedDirectories: Set<Path>,
    private val virtualDirectories: Set<Path>,
    val sourceSha256: String,
    val manifest: Path,
    val initScript: Path,
    private val cancellationCheck: () -> Unit,
) {
    fun verifySourceUnchanged() {
        require(virtualDirectories.none { Files.exists(it, LinkOption.NOFOLLOW_LINKS) }) {
            "构建期间原工程的逻辑父模块目录已变化，请重新构建"
        }
        require(fingerprint(roots, excludedDirectories, cancellationCheck) == sourceSha256) {
            "构建期间原工程或外部模块内容已变化，请重新构建；本次副本产物不会交付"
        }
    }

    companion object {
        fun create(original: Path, profile: JsonObject, settings: ProjectSettings, job: Path, tools: AutoIntegrationTools,
                   cancellationCheck: () -> Unit): ProjectWorkspace {
            val source = original.toRealPath()
            val projects = profile.getValue("projects").jsonArray.map { it.jsonObject }
            val androidModules = profile.getValue("modules").jsonArray.map { it.jsonObject }.associateBy { it.getValue("path").jsonPrimitive.content }
            val virtualDirectories = mutableSetOf<Path>()
            val projectDirectories = projects.associate { entry ->
                val module = entry.getValue("path").jsonPrimitive.content
                val input = Path.of(entry.getValue("directory").jsonPrimitive.content).toAbsolutePath().normalize()
                val resolved = if (Files.exists(input, LinkOption.NOFOLLOW_LINKS)) {
                    require(input.isDirectory()) { "模块 $module 的工程目录无效：$input" }
                    input.toRealPath()
                } else {
                    require(module !in androidModules && projects.any { it.getValue("path").jsonPrimitive.content.startsWith("$module:") }) {
                        "模块 $module 的工程目录不存在：$input"
                    }
                    // Gradle creates grouping parents for paths such as :internal:chooserx without physical directories.
                    input.toFile().canonicalFile.toPath().also { virtualDirectories.add(it) }
                }
                module to resolved
            }
            val moduleVariants = resolveModuleVariants(androidModules, settings)
            val directory = createWorkspaceDirectory(job)
            require(!directory.startsWith(source)) { "任务存储目录不能位于所选工程内，请更换工程或客户端存储位置" }
            Files.createDirectories(directory)
            val requestedPaths = (listOf(original) + projects.map { Path.of(it.getValue("directory").jsonPrimitive.content) } +
                listOf("includedBuilds", "externalInputs").flatMap { key -> profile[key]?.jsonArray.orEmpty().map { Path.of(it.jsonPrimitive.content) } })
                .filter { it.isDirectory() }.map { it.toAbsolutePath().normalize() }
            val requested = requestedPaths.map { it.toRealPath() }
            // Sibling Android modules commonly share scripts/assets above their projectDir (e.g. TUIKit).
            val roots = requested.map { path ->
                if (!path.startsWith(source) && path.startsWith(source.parent)) source.parent.resolve(source.parent.relativize(path).getName(0)) else path
            }.distinct().sortedBy { it.nameCount }.fold(mutableListOf<Path>()) { result, path ->
                if (result.none { path.startsWith(it) }) result.add(path)
                result
            }
            require(roots.none { directory.startsWith(it) }) { "任务工作区与外部输入目录重叠，无法安全复制" }
            val excluded = projects.map { Path.of(it.getValue("buildDirectory").jsonPrimitive.content).toFile().canonicalFile.toPath() }.toSet()
            val before = fingerprint(roots, excluded, cancellationCheck)
            val anchors = (roots + virtualDirectories).groupBy { it.root }.mapValues { (_, inputs) ->
                var common = inputs.first().parent ?: inputs.first().root
                while (inputs.any { !it.startsWith(common) }) common = common.parent ?: common.root
                common
            }
            fun mirror(path: Path): Path {
                val absolute = path.toAbsolutePath().normalize()
                val volume = absolute.root.toString().replace(Regex("[^A-Za-z0-9]"), "_")
                return directory.resolve("tree").resolve(volume).resolve(anchors.getValue(absolute.root).relativize(absolute))
            }
            val mappings = roots.map { it to mirror(it) }
            val replacements = (mappings + requestedPaths.map { it to mirror(it.toRealPath()) }).flatMap { (from, to) -> listOf(
                from.toString().replace("\\", "\\\\") to to.toString().replace("\\", "\\\\"),
                from.toString().replace('\\', '/') to to.toString().replace('\\', '/'),
            ) }.toMap()
            val relocation = Regex(replacements.keys.sortedByDescending { it.length }.joinToString("|", "(?:", ")(?=[/\\\\\"'\\s;]|$)", transform = Regex::escape))
            val rewrites = mutableListOf<String>()
            var files = 0
            var bytes = 0L
            for ((root, targetRoot) in mappings) {
                walkInputs(root, excluded, cancellationCheck) { path ->
                    val target = targetRoot.resolve(root.relativize(path))
                    Files.createDirectories(target.parent)
                    Files.copy(path, target, StandardCopyOption.COPY_ATTRIBUTES)
                    files++
                    bytes += target.fileSize()
                    // Only relocate known absolute input roots in build configuration, never business source text.
                    if (path.name.endsWith(".gradle") || path.name.endsWith(".gradle.kts") || path.name.endsWith(".properties") ||
                        path.name.endsWith(".cmake") || path.name == "CMakeLists.txt") {
                        val content = target.readBytes()
                        var text = content.toString(Charsets.UTF_8)
                        if (text.toByteArray(Charsets.UTF_8).contentEquals(content)) {
                            text = relocation.replace(text) { replacements.getValue(it.value) }
                            if (!text.toByteArray(Charsets.UTF_8).contentEquals(content)) {
                                target.toFile().setWritable(true, true)
                                target.writeText(text)
                                rewrites += directory.relativize(target).joinToString("/")
                            }
                        }
                    }
                }
            }
            require(fingerprint(roots, excluded, cancellationCheck) == before) { "复制期间原工程内容已变化，请重试" }
            require(virtualDirectories.none { Files.exists(it, LinkOption.NOFOLLOW_LINKS) }) { "复制期间原工程的逻辑父模块目录已变化，请重试" }
            projectDirectories.values.forEach { Files.createDirectories(mirror(it)) }
            val project = mirror(source)
            val localProperties = project.resolve("local.properties")
            val local = Properties().apply { if (localProperties.isRegularFile()) Files.newInputStream(localProperties).use { load(it) } }
            local.setProperty("sdk.dir", Path.of(settings.sdk).toAbsolutePath().normalize().toString())
            if (localProperties.exists()) localProperties.toFile().setWritable(true, true)
            Files.newOutputStream(localProperties).use { local.store(it, "AppShield workspace SDK") }
            val runtimeClasses = directory.resolve("tools/shield-runtime-classes.jar")
            Files.createDirectories(runtimeClasses.parent)
            ZipFile(tools.runtime.toFile()).use { zip -> zip.getInputStream(requireNotNull(zip.getEntry("classes.jar"))).use { input -> Files.copy(input, runtimeClasses) } }
            val manifest = job.resolve("diagnostics/workspace.json")
            atomicJson(manifest, buildJsonObject {
                put("schemaVersion", 1); put("mode", "AUTOMATIC_WORKSPACE"); put("originalProjectDirectory", source.toString())
                put("workspaceDirectory", directory.toString())
                put("projectDirectory", project.toString()); put("sourceSha256", before); put("copiedFiles", files); put("copiedBytes", bytes)
                put("roots", buildJsonArray { mappings.forEach { (from, to) -> add(buildJsonObject { put("source", from.toString()); put("copy", to.toString()) }) } })
                put("relocatedBuildFiles", buildJsonArray { rewrites.forEach { add(it) } })
                put("moduleVariants", buildJsonObject { moduleVariants.forEach { (module, variant) -> put(module, variant) } })
                put("modules", buildJsonArray { moduleVariants.forEach { (target, variant) -> add(buildJsonObject {
                    put("path", target); put("alreadyApplied", androidModules.getValue(target)["appShieldApplied"]?.jsonPrimitive?.boolean ?: false)
                    put("variant", variant)
                }) } })
                put("projectDirectories", buildJsonArray { projects.forEach { add(buildJsonObject {
                    val input = projectDirectories.getValue(it.getValue("path").jsonPrimitive.content)
                    put("path", it.getValue("path")); put("source", it.getValue("directory")); put("copy", mirror(input).toString())
                    put("virtualParent", input in virtualDirectories)
                }) } })
                put("applicationModule", settings.module)
                put("pluginClasspath", buildJsonArray { tools.pluginClasspath.forEach { add(buildJsonObject { put("path", it.toString()); put("sha256", sha256(it)) }) } })
                put("runtime", tools.runtime.toString()); put("runtimeSha256", sha256(tools.runtime)); put("runtimeClasses", runtimeClasses.toString())
                put("integrationResult", job.resolve("diagnostics/auto-integration.json").toString())
            })
            val initScript = directory.resolve("auto-integrate.init.gradle")
            requireNotNull(ProjectWorkspace::class.java.getResourceAsStream("/auto-integrate.init.gradle")).use { Files.copy(it, initScript) }
            return ProjectWorkspace(directory, project, roots, excluded, virtualDirectories, before, manifest, initScript, cancellationCheck)
        }

        private fun fingerprint(roots: List<Path>, excluded: Set<Path>, cancellationCheck: () -> Unit): String {
            val digest = MessageDigest.getInstance("SHA-256")
            for (root in roots) {
                val entries = mutableListOf<Path>()
                walkInputs(root, excluded, cancellationCheck) { entries.add(it) }
                for (path in entries.sorted()) {
                    cancellationCheck()
                    digest.update(path.toString().toByteArray(Charsets.UTF_8)); digest.update(0)
                    digest.update(sha256(path).toByteArray(Charsets.US_ASCII)); digest.update(0)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }

        private fun walkInputs(root: Path, excluded: Set<Path>, cancellationCheck: () -> Unit, visit: (Path) -> Unit) {
            Files.walkFileTree(root, setOf(FileVisitOption.FOLLOW_LINKS), Int.MAX_VALUE, object : SimpleFileVisitor<Path>() {
                override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                    cancellationCheck()
                    if (dir in excluded || dir.name in setOf(".git", ".gradle", ".kotlin", ".idea", ".cxx", ".externalNativeBuild") ||
                        (dir.name == "build" && (dir.parent.resolve("build.gradle").exists() || dir.parent.resolve("build.gradle.kts").exists()))) return FileVisitResult.SKIP_SUBTREE
                    return FileVisitResult.CONTINUE
                }
                override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                    cancellationCheck()
                    if (attrs.isRegularFile && file.name != ".appshield-build.lock") visit(file)
                    return FileVisitResult.CONTINUE
                }
            })
        }
    }
}

/** Keep legacy CMake flags that concatenate source paths working with macOS Application Support. */
internal fun createWorkspaceDirectory(job: Path): Path {
    val canonicalJob = job.toRealPath()
    val inline = canonicalJob.resolve("workspace")
    val directory = if (inline.toString().none { it.isWhitespace() }) Files.createDirectories(inline) else {
        val candidates = mutableListOf(Path.of(System.getProperty("java.io.tmpdir")))
        if (System.getProperty("os.name").startsWith("Windows")) {
            candidates.add(Path.of(System.getenv("PUBLIC") ?: "C:/Users/Public", "AppShield", "workspaces"))
            candidates.add(Path.of((System.getenv("SystemDrive") ?: "C:") + "/AppShieldWork"))
        } else candidates.add(Path.of("/tmp"))
        var selected: Path? = null
        val failures = mutableListOf<String>()
        for (candidate in candidates.distinct()) {
            val root = candidate.toFile().canonicalFile.toPath()
            if (root.toString().any { it.isWhitespace() }) continue
            try {
                Files.createDirectories(root)
                val prefix = "appshield-" + job.name.replace(Regex("[^A-Za-z0-9_-]"), "_").take(40) + "-"
                selected = Files.createTempDirectory(root, prefix).toRealPath()
                break
            } catch (error: Exception) { failures += "$root: ${error.message}" }
        }
        selected ?: error("无法创建不含空格的 Native 工程工作区：${failures.joinToString()}。请检查本机临时目录权限")
    }
    try {
        if (System.getProperty("os.name").startsWith("Windows")) {
            val acl = requireNotNull(Files.getFileAttributeView(directory, AclFileAttributeView::class.java)) { "工作区文件系统须支持访问权限" }
            acl.acl = listOf(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(Files.getOwner(directory))
                .setPermissions(EnumSet.allOf(AclEntryPermission::class.java)).build())
        }
        val token = UUID.randomUUID().toString()
        directory.resolve(".appshield-owner").writeText(token)
        atomicJson(canonicalJob.resolve("workspace-location.json"), buildJsonObject {
            put("path", directory.toString()); put("token", token)
        })
        return directory
    } catch (error: Exception) { deleteWorkspace(directory); throw error }
}

internal fun cleanupProjectWorkspace(job: Path) {
    val location = job.resolve("workspace-location.json")
    if (location.isRegularFile()) {
        val record = reportJson.parseToJsonElement(location.readText()).jsonObject
        val directory = Path.of(record.getValue("path").jsonPrimitive.content)
        if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            require(!Files.isSymbolicLink(directory) && directory.resolve(".appshield-owner").readText() == record.getValue("token").jsonPrimitive.content) {
                "工作区归属标记不匹配，未清理：$directory"
            }
            deleteWorkspace(directory)
        }
        Files.delete(location)
    }
    deleteWorkspace(job.resolve("workspace")) // Recover previews created before external workspaces were introduced.
}

internal fun deleteWorkspace(directory: Path) {
    if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) return
    Files.walkFileTree(directory, object : SimpleFileVisitor<Path>() {
        override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
            if (!attrs.isSymbolicLink) file.toFile().setWritable(true, true)
            Files.delete(file)
            return FileVisitResult.CONTINUE
        }
        override fun postVisitDirectory(dir: Path, error: java.io.IOException?): FileVisitResult {
            if (error != null) throw error
            Files.delete(dir)
            return FileVisitResult.CONTINUE
        }
    })
}
