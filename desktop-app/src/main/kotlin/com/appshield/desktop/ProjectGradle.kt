package com.appshield.desktop

import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.util.Properties
import kotlin.io.path.*

internal data class GradleInstallation(val directory: Path, val version: String)

internal data class ProjectGradle(
    val source: String,
    val version: String,
    val installation: Path?,
    val wrapperFile: Path?,
    val userHome: Path,
)

internal fun resolveGradleInstallation(value: String): GradleInstallation {
    val input = value.trim().removeSurrounding("\"").removeSurrounding("'")
    require(input.isNotBlank()) { "请选择完整 Gradle 安装目录" }
    var home = Path.of(if (input == "~" || input.startsWith("~/") || input.startsWith("~\\")) System.getProperty("user.home") + input.drop(1) else input).toAbsolutePath().normalize()
    if (home.isRegularFile() && home.name in setOf("gradle", "gradle.bat")) home = home.toRealPath().parent
    if (home.name == "bin") home = home.parent
    val launcher = if (System.getProperty("os.name").startsWith("Windows")) "gradle.bat" else "gradle"
    val core = runCatching { Files.list(home.resolve("lib")).use { files ->
        files.filter { it.name.matches(Regex("gradle-core-\\d.+\\.jar")) && it.isRegularFile() }.toList()
    } }.getOrDefault(emptyList())
    require(core.size == 1 && home.resolve("bin/$launcher").isRegularFile()) {
        "Gradle 目录无效：$home。请选择包含 bin/$launcher 和 lib/gradle-core-<版本>.jar 的完整发行版"
    }
    return GradleInstallation(home.toRealPath(), core.single().name.removePrefix("gradle-core-").removeSuffix(".jar"))
}

/** Read the selected project's wrapper each time; never substitute a different cached distribution for it. */
internal fun resolveProjectGradle(
    project: Path,
    automatic: Boolean,
    configuredHome: String,
    userHome: Path = Path.of(System.getenv("GRADLE_USER_HOME") ?: System.getProperty("gradle.user.home") ?: "${System.getProperty("user.home")}/.gradle"),
): ProjectGradle {
    val gradleUserHome = userHome.toAbsolutePath().normalize()
    if (!automatic) {
        val selected = resolveGradleInstallation(configuredHome)
        return ProjectGradle("手动配置", selected.version, selected.directory, null, gradleUserHome)
    }
    require(project.isDirectory()) { "请选择存在的 Android 工程目录后检测 Gradle" }
    val wrapper = project.resolve("gradle/wrapper/gradle-wrapper.properties")
    if (wrapper.isRegularFile()) {
        val properties = Properties().apply { Files.newInputStream(wrapper).use { load(it) } }
        val url = properties.getProperty("distributionUrl")?.trim().orEmpty()
        require(url.isNotEmpty()) { "工程 Wrapper 缺少 distributionUrl：$wrapper" }
        val filename = runCatching { URI(url).path?.substringAfterLast('/') }.getOrNull()
        val version = filename?.let { Regex("gradle-(.+)-(?:bin|all)\\.zip").matchEntire(it)?.groupValues?.get(1) }
        require(version != null) { "无法识别工程 Wrapper 的 Gradle 版本，请检查 $wrapper 或切换手动配置" }
        return ProjectGradle("工程 Wrapper", version, null, wrapper.toAbsolutePath().normalize(), gradleUserHome)
    }
    val local = mutableListOf<GradleInstallation>()
    for (parent in listOf(".tools", "tools", "gradle")) {
        val directories = runCatching { Files.list(project.resolve(parent)).use { files -> files.filter { it.isDirectory() && it.name.startsWith("gradle-") }.sorted().toList() } }.getOrDefault(emptyList())
        for (directory in directories) runCatching { resolveGradleInstallation(directory.toString()) }.getOrNull()?.let { local.add(it) }
    }
    if (local.isNotEmpty()) {
        require(local.map { it.version }.distinct().size == 1) { "工程包含多个 Gradle 版本：${local.map { it.version }.distinct().joinToString()}。请使用工程 Wrapper 或手动选择，避免误用版本" }
        val selected = local.first()
        return ProjectGradle("工程本地目录", selected.version, selected.directory, null, gradleUserHome)
    }
    if (configuredHome.isNotBlank()) {
        runCatching { resolveGradleInstallation(configuredHome) }.getOrNull()?.let {
            return ProjectGradle("已配置本地目录", it.version, it.directory, null, gradleUserHome)
        }
    }
    val cached = mutableListOf<GradleInstallation>()
    val distributions = runCatching { Files.list(gradleUserHome.resolve("wrapper/dists")).use { files -> files.filter { it.isDirectory() && it.name.matches(Regex("gradle-.+-(bin|all)")) }.sorted().toList() } }.getOrDefault(emptyList())
    for (cache in distributions) {
        val distribution = cache.name
        val version = distribution.removePrefix("gradle-").removeSuffix("-bin").removeSuffix("-all")
        val directories = runCatching { Files.list(cache).use { it.filter { path -> path.isDirectory() }.sorted().toList() } }.getOrDefault(emptyList())
        for (directory in directories) {
            if (!directory.resolve("$distribution.zip.ok").isRegularFile()) continue
            runCatching { resolveGradleInstallation(directory.resolve("gradle-$version").toString()) }.getOrNull()?.takeIf { it.version == version }?.let { cached.add(it) }
        }
    }
    if (cached.isNotEmpty()) {
        require(cached.map { it.version }.distinct().size == 1) {
            "工程没有 Wrapper，本机缓存包含多个 Gradle 版本：${cached.map { it.version }.distinct().joinToString()}。请手动选择该工程使用的版本"
        }
        val selected = cached.first()
        return ProjectGradle("本机 Wrapper 缓存", selected.version, selected.directory, null, gradleUserHome)
    }
    throw IllegalArgumentException("工程未包含 Gradle Wrapper，也未找到明确的本地发行版。请补齐工程 Wrapper，或关闭自动检测后选择该工程使用的安装目录")
}
