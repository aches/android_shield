package com.appshield.desktop

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.Properties
import kotlin.io.path.*

internal val detectedBuildJdkHome: String by lazy { discoverBuildJdk() }

/** Resolve user-selected JDK bundles, bin directories and launchers to a complete build JDK. */
internal fun resolveBuildJdkHome(value: String): Path {
    val input = value.trim().removeSurrounding("\"").removeSurrounding("'")
    require(input.isNotBlank()) { "未检测到完整构建 JDK，请在工具链配置中选择适合该工程的 JDK 目录" }
    var home = Path.of(if (input == "~" || input.startsWith("~/") || input.startsWith("~\\")) System.getProperty("user.home") + input.drop(1) else input).toAbsolutePath().normalize()
    if (home.isRegularFile() && home.name in setOf("java", "javac", "java.exe", "javac.exe")) home = home.toRealPath().parent
    if (home.name == "bin") home = home.parent
    if (home.resolve("Contents/Home").isDirectory()) home = home.resolve("Contents/Home")
    require(home.resolve("bin/${executable("java")}").isRegularFile() && home.resolve("bin/${executable("javac")}").isRegularFile()) {
        "JDK 路径无效：$home。请选择同时含 bin/${executable("java")} 和 bin/${executable("javac")} 的完整 JDK；macOS 通常为 .jdk/Contents/Home"
    }
    require(buildJdkMajor(home) >= 8) { "构建 JDK 版本无效：$home。请选择完整 JDK 8 或更新版本，不能使用精简运行时" }
    return home.toRealPath()
}

internal fun buildJdkMajor(home: Path): Int {
    val release = home.resolve("release")
    val version = if (release.isRegularFile()) Regex("(?m)^JAVA_VERSION=\"([^\"]+)").find(release.readText())?.groupValues?.get(1) else null
    val number = version?.removePrefix("1.")?.takeWhile { it.isDigit() }?.toIntOrNull()
    require(number != null) { "无法识别完整 JDK 的版本：$home" }
    return number
}

internal fun jdkCanRunGradle(major: Int, gradleVersion: String): Boolean {
    val match = Regex("^(\\d+)\\.(\\d+)").find(gradleVersion) ?: return false
    val gradle = match.groupValues[1].toInt() * 1000 + match.groupValues[2].toInt()
    val minimum = mapOf(8 to 2000, 9 to 4003, 10 to 4007, 11 to 5000, 12 to 5004, 13 to 6000,
        14 to 6003, 15 to 6007, 16 to 7000, 17 to 7003, 18 to 7005, 19 to 7006, 20 to 8003,
        21 to 8005, 22 to 8008, 23 to 8010, 24 to 8014, 25 to 9001)[major] ?: return false
    return gradle >= minimum && (major >= 17 || gradle < 9000)
}

internal fun resolveProjectBuildJdk(project: Path, configuredHome: String, automatic: Boolean, gradleVersion: String): Path {
    if (!automatic) {
        val home = resolveBuildJdkHome(configuredHome)
        require(jdkCanRunGradle(buildJdkMajor(home), gradleVersion)) { "JDK ${buildJdkMajor(home)} 无法运行工程 Gradle $gradleVersion，请选择兼容 JDK 或开启自动匹配" }
        return home
    }
    val candidates = mutableListOf<String>()
    for ((file, key) in listOf("gradle.properties" to "org.gradle.java.home", ".gradle/config.properties" to "java.home")) {
        val path = project.resolve(file)
        if (path.isRegularFile()) {
            val properties = Properties().apply { Files.newInputStream(path).use { load(it) } }
            properties.getProperty(key)?.takeIf { it.isNotBlank() }?.let {
                candidates += if (!it.startsWith("~") && !Path.of(it).isAbsolute) project.resolve(it).toString() else it
            }
        }
    }
    candidates += listOfNotNull(configuredHome.takeIf { it.isNotBlank() }, System.getenv("APPSHIELD_JAVA_HOME"), System.getenv("JAVA_HOME"), System.getProperty("java.home"))
    val selected = discoverBuildJdk(candidates, accepts = { jdkCanRunGradle(buildJdkMajor(it), gradleVersion) })
    require(selected.isNotBlank()) { "未找到能运行工程 Gradle $gradleVersion 的完整 JDK，请在工具链配置中手动选择" }
    return Path.of(selected)
}

/** The packaged desktop runtime can launch the UI without containing any JDK command-line tools. */
internal fun discoverBuildJdk(
    configuredHomes: List<String> = listOfNotNull(System.getenv("APPSHIELD_JAVA_HOME"), System.getenv("JAVA_HOME"), System.getProperty("java.home")),
    osName: String = System.getProperty("os.name"),
    accepts: (Path) -> Boolean = { true },
): String {
    for (candidate in configuredHomes) runCatching { resolveBuildJdkHome(candidate).takeIf(accepts) }.getOrNull()?.let { return it.toString() }
    if (osName.contains("Mac")) {
        val arch = if (System.getProperty("os.arch") in setOf("aarch64", "arm64")) "arm64" else "x86_64"
        for (version in listOf("17", "11", "21", "1.8")) {
            val home = runCatching {
                val process = ProcessBuilder("/usr/libexec/java_home", "-v", version, "-a", arch).redirectErrorStream(true).start()
                try {
                    if (process.waitFor(3, TimeUnit.SECONDS) && process.exitValue() == 0) {
                        process.inputStream.bufferedReader().use { it.readText().trim() }
                    } else null
                } finally { if (process.isAlive) process.destroyForcibly() }
            }.getOrNull()
            if (home != null) runCatching { resolveBuildJdkHome(home).takeIf(accepts) }.getOrNull()?.let { return it.toString() }
        }
    }
    val candidates = mutableListOf<Path>()
    if (osName.startsWith("Windows")) {
        for (base in listOfNotNull(System.getenv("ProgramFiles"), System.getenv("ProgramW6432")).distinct()) {
            for (vendor in listOf("Java", "Eclipse Adoptium", "Microsoft")) {
                runCatching { Files.list(Path.of(base, vendor)).use { paths -> candidates.addAll(paths.filter { it.isDirectory() }.toList().sortedDescending()) } }
            }
            candidates.add(Path.of(base, "Android/Android Studio/jbr"))
        }
    }
    for (directory in System.getenv("PATH").orEmpty().split(java.io.File.pathSeparator).filter { it.isNotBlank() }) {
        runCatching { candidates.add(Path.of(directory, executable("java"))) }
    }
    for (candidate in candidates) runCatching { resolveBuildJdkHome(candidate.toString()).takeIf(accepts) }.getOrNull()?.let { return it.toString() }
    return ""
}
