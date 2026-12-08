package com.appshield.desktop

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import java.awt.Desktop
import java.nio.file.Path
import javax.swing.JFileChooser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.flow.first
import kotlinx.serialization.json.*

@OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
fun main(args: Array<String>) {
    if (args.firstOrNull() == "--render-preview") {
        require(args.size == 2) { "用法：--render-preview <PNG路径>" }
        val engine = ShieldEngine(java.nio.file.Files.createTempDirectory("appshield-preview-"))
        val scene = androidx.compose.ui.ImageComposeScene(width = 1180, height = 1060) { AppShieldWindow(engine) }
        try {
            val destination = Path.of(args[1]).toAbsolutePath()
            java.nio.file.Files.createDirectories(destination.parent)
            val data = requireNotNull(scene.render().encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG))
            java.nio.file.Files.write(destination, data.bytes)
            data.close()
            println("预览构建 JDK：${engine.loadSettings().javaHome.ifBlank { "未检测到完整 JDK" }}")
            println("界面预览：$destination")
        } finally { scene.close(); engine.close() }
        return
    }
    if (args.firstOrNull() == "--inspect-apk") {
        require(args.size == 2) { "用法：--inspect-apk <APK路径>" }
        println(ArtifactPipeline.verifyIntegrity(Path.of(args[1])))
        return
    }
    if (args.firstOrNull() == "--read-channel") {
        require(args.size == 2) { "用法：--read-channel <APK路径>" }
        val apk = Path.of(args[1]).toAbsolutePath().normalize()
        require(java.nio.file.Files.isRegularFile(apk)) { "APK 文件不存在：$apk" }
        val channel = ArtifactPipeline.readChannel(apk)
        println(reportJson.encodeToString(JsonObject.serializer(), buildJsonObject {
            put("apk", apk.toString())
            if (channel != null) put("channel", channel) else put("channel", JsonNull)
        }))
        return
    }
    if (args.firstOrNull() == "--write-channels") {
        require(args.size in 4..5) { "用法：--write-channels <已签名APK> <输出目录> <渠道列表(逗号分隔)> [Android SDK目录]" }
        println(reportJson.encodeToString(JsonObject.serializer(), writeChannelsCli(
            Path.of(args[1]), Path.of(args[2]), args[3], args.getOrNull(4)?.let(Path::of)
        )))
        return
    }
    if (args.firstOrNull() == "--inspect-project") {
        require(args.size in 3..4) { "用法：--inspect-project <工程目录> <画像JSON路径> [应用模块]" }
        val output = Path.of(args[2]).toAbsolutePath().normalize()
        java.nio.file.Files.createDirectories(output.parent)
        val temporary = java.nio.file.Files.createTempDirectory("appshield-inspect-")
        try {
            ShieldEngine(temporary).use { engine ->
                engine.describe(ProjectSettings(project = Path.of(args[1]).toAbsolutePath().normalize().toString(), module = args.getOrElse(3) { ":app" }))
                val result = runBlocking { withTimeout(180_000) { engine.state.first { !it.busy && (it.profile != null || it.error != null) } } }
                if (result.error != null) {
                    val log = output.resolveSibling(output.fileName.toString() + ".log")
                    java.nio.file.Files.writeString(log, result.logs.joinToString("\n"))
                    error("工程检查失败：${result.error}；诊断日志：$log")
                }
                val profile = requireNotNull(result.profile)
                atomicJson(output, profile)
                val toolchain = profile.getValue("toolchain").jsonObject
                println("工程检查完成：Gradle ${toolchain.getValue("gradle").jsonPrimitive.content} · AGP ${toolchain.getValue("agp").jsonPrimitive.content}；画像：$output")
            }
        } finally { temporary.toFile().deleteRecursively() }
        return
    }
    application {
        val engine = remember { ShieldEngine() }
        Window(onCloseRequest = { engine.close(); exitApplication() }, title = "AppShield · Android 本地加固", state = rememberWindowState(width = 1180.dp, height = 860.dp)) {
            AppShieldWindow(engine)
        }
    }
}

@Composable
private fun AppShieldWindow(engine: ShieldEngine) {
    val state by engine.state.collectAsState()
    var settings by remember { mutableStateOf(engine.loadSettings()) }
    var password by remember { mutableStateOf("") }
    var keyPassword by remember { mutableStateOf("") }
    var advanced by remember { mutableStateOf(false) }
    var batchChannelPanel by remember { mutableStateOf(false) }
    var batchApkPath by remember { mutableStateOf("") }
    var batchOutputDir by remember { mutableStateOf("") }
    var batchChannels by remember { mutableStateOf("") }
    var detectedGradle by remember { mutableStateOf<ProjectGradle?>(null) }
    var gradleDetectionError by remember { mutableStateOf<String?>(null) }
    var detectedJavaHome by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(settings.project, settings.autoGradle, settings.gradleHome, settings.autoJava, settings.javaHome) {
        detectedGradle = null
        gradleDetectionError = null
        detectedJavaHome = null
        if (settings.project.isNotBlank()) {
            delay(250)
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val project = Path.of(settings.project)
                    val gradle = resolveProjectGradle(project, settings.autoGradle, settings.gradleHome)
                    gradle to resolveProjectBuildJdk(project, settings.javaHome, settings.autoJava, gradle.version)
                }
            }
            detectedGradle = result.getOrNull()?.first
            detectedJavaHome = result.getOrNull()?.second?.toString()
            gradleDetectionError = result.exceptionOrNull()?.message
        }
    }
    val toolsDirectory = remember {
        listOfNotNull(System.getProperty("compose.application.resources.dir")?.let { Path.of(it, "AppShieldTools") },
            Path.of(System.getProperty("user.dir"), "desktop-app/build/bundle-resources/common/AppShieldTools"))
            .firstOrNull { java.nio.file.Files.isDirectory(it) }
    }
    val colors = lightColorScheme(primary = Color(0xFF145E50), secondary = Color(0xFF52665F), background = Color(0xFFF6F7F4), surface = Color.White, surfaceVariant = Color(0xFFEDF1EC))
    MaterialTheme(colorScheme = colors) {
        Row(Modifier.fillMaxSize().background(colors.background)) {
            Column(Modifier.width(206.dp).fillMaxHeight().background(Color(0xFF152E27)).padding(24.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
                Surface(color = Color(0xFFD6E8BF), shape = RoundedCornerShape(12.dp)) { Text("S", Modifier.padding(horizontal = 15.dp, vertical = 9.dp), fontWeight = FontWeight.Bold, fontSize = 26.sp, color = Color(0xFF183D30)) }
                Text("AppShield", color = Color.White, fontSize = 23.sp, fontWeight = FontWeight.SemiBold)
                Text("Android 本地加固", color = Color(0xFFADBEAE), fontSize = 13.sp)
                HorizontalDivider(color = Color(0xFF3A5045))
                Text("01  工程与配置", color = Color(0xFFD6E8BF), fontWeight = FontWeight.Medium)
                Text("02  保护构建", color = Color(0xFFADBEAE))
                Text("03  验证与交付", color = Color(0xFFADBEAE))
                Spacer(Modifier.weight(1f))
                Text("本地执行\n签名材料留在本机", color = Color(0xFFADBEAE), lineHeight = 22.sp, fontSize = 12.sp)
                Text("0.1.0 · 研发预览", color = Color(0xFFADBEAE), fontSize = 11.sp)
            }
            Column(Modifier.weight(1f).fillMaxHeight().verticalScroll(rememberScrollState()).padding(32.dp), verticalArrangement = Arrangement.spacedBy(22.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Android 应用加固", fontSize = 29.sp, fontWeight = FontWeight.SemiBold)
                        Text("选择工程，构建保护包，核对验证结果。", Modifier.padding(top = 7.dp), color = colors.secondary)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { toolsDirectory?.let { Desktop.getDesktop().open(it.toFile()) } }, enabled = toolsDirectory != null) { Text("工具与接入说明") }
                        OutlinedButton(onClick = { Desktop.getDesktop().open(applicationStorage().toFile()) }) { Text("任务目录") }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    SummaryCard("工程检查", if (state.profile != null) "已读取画像" else "待检查", Modifier.weight(1f))
                    SummaryCard("构建阶段", state.stage, Modifier.weight(1.6f))
                    SummaryCard("交付验证", if (state.outputs.isNotEmpty()) "待设备验证" else "待执行", Modifier.weight(1f))
                }
                Section("01", "工程与保护范围") {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(settings.project, { settings = settings.copy(project = it) }, Modifier.weight(1f), label = { Text("Android 工程目录") }, singleLine = true, enabled = !state.busy)
                        OutlinedButton(onClick = { selectPath(true)?.let { settings = settings.copy(project = it) } }, enabled = !state.busy) { Text("选择工程") }
                    }
                    if (settings.project.isNotBlank()) {
                        val gradle = detectedGradle
                        Text(gradleDetectionError ?: if (gradle != null) "Gradle ${gradle.version} · ${gradle.source}：${gradle.installation ?: "按工程配置，优先使用缓存"}" else "正在检测工程 Gradle…",
                            color = if (gradleDetectionError != null) colors.error else colors.secondary, fontSize = 12.sp)
                        state.profile?.takeIf { it["projectDirectory"]?.jsonPrimitive?.content == runCatching { Path.of(settings.project).toAbsolutePath().normalize().toString() }.getOrNull() }
                            ?.get("toolchain")?.jsonObject?.let { toolchain ->
                            Text("已检查：AGP ${toolchain["agp"]?.jsonPrimitive?.content} · JDK ${toolchain["jdk"]?.jsonPrimitive?.content}", color = colors.secondary, fontSize = 12.sp)
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        OutlinedTextField(settings.module, { settings = settings.copy(module = it) }, Modifier.weight(1f), label = { Text("应用模块") }, placeholder = { Text(":app") }, singleLine = true, enabled = !state.busy)
                        OutlinedTextField(settings.variant, { settings = settings.copy(variant = it) }, Modifier.weight(1f), label = { Text("Release Variant") }, placeholder = { Text("release") }, singleLine = true, enabled = !state.busy)
                    }
                    OutlinedTextField(settings.packages, { settings = settings.copy(packages = it) }, Modifier.fillMaxWidth(), label = { Text("自有代码包名，多个包使用逗号分隔") }, placeholder = { Text("com.example.app.core") }, singleLine = true, enabled = !state.busy)
                    OutlinedTextField(settings.ownedModules, { settings = settings.copy(ownedModules = it) }, Modifier.fillMaxWidth(), label = { Text("一起保护的一方 Library 模块，逗号分隔") }, placeholder = { Text(":rules,:core") }, singleLine = true, enabled = !state.busy)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(settings.protectStrings, { settings = settings.copy(protectStrings = it) }, enabled = !state.busy)
                        Text("字符串保护", fontWeight = FontWeight.Medium)
                        Spacer(Modifier.width(24.dp))
                        Text("R8 混淆 · DEX / SO / 资源完整性校验", color = colors.secondary, fontSize = 13.sp)
                    }
                    Text("加固时自动创建工程副本并接入插件，保留原工程和 Wrapper。C++ 目标仍通过随附 CMake 模块接入。", color = colors.secondary, fontSize = 12.sp)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(settings.methodVm, { settings = settings.copy(methodVm = it) }, enabled = !state.busy)
                        Text("整数核心方法保护（VM 首版）", fontWeight = FontWeight.Medium)
                    }
                    if (settings.methodVm) {
                        Text("适用于32位整数计算、条件和循环；单次调用最多执行1000万条VM指令。自动选择时跳过不支持的方法，指定具体方法失败时停止构建。", color = colors.secondary, fontSize = 12.sp)
                        OutlinedTextField(settings.methodVmSelectors, { settings = settings.copy(methodVmSelectors = it) }, Modifier.fillMaxWidth(),
                            label = { Text("保护范围，每行一项") }, minLines = 2, maxLines = 5, enabled = !state.busy,
                            supportingText = { Text("* 自动选择自有包内支持的方法；也可填写类名前缀*，或 com.example.Core#calculate(II)I。构建后显示实际覆盖。") })
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(settings.promptInjection, { settings = settings.copy(promptInjection = it) }, enabled = !state.busy)
                        Text("AI 逆向干扰实验（Prompt Injection）", fontWeight = FontWeight.Medium)
                    }
                    if (settings.promptInjection) {
                        Text("仅供测试：将提示文本写入 APK，观察 AI 分析行为，干扰效果尚未验证。请使用测试签名。", color = colors.secondary, fontSize = 12.sp)
                        OutlinedTextField(settings.promptInjectionText, { settings = settings.copy(promptInjectionText = it) }, Modifier.fillMaxWidth(),
                            label = { Text("实验提示文本") }, minLines = 3, maxLines = 7, enabled = !state.busy,
                            supportingText = { Text("最多 8192 UTF-8 字节；可修改文本后重新构建，进行对照测试。") })
                    }
                    TextButton(onClick = { advanced = !advanced }) { Text(if (advanced) "收起工具链配置" else "配置 SDK / JDK / Gradle") }
                    if (advanced) {
                        OutlinedTextField(settings.sdk, { settings = settings.copy(sdk = it) }, Modifier.fillMaxWidth(), label = { Text("Android SDK") }, singleLine = true, enabled = !state.busy)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(settings.autoJava, { settings = settings.copy(autoJava = it) }, enabled = !state.busy)
                            Text("自动匹配工程 JDK", fontWeight = FontWeight.Medium)
                        }
                        if (settings.autoJava) {
                            Text(detectedJavaHome ?: "按工程 Gradle 与 JDK 配置自动选择完整 JDK", color = colors.secondary, fontSize = 12.sp)
                        } else Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(settings.javaHome, { settings = settings.copy(javaHome = it) }, Modifier.weight(1f), label = { Text("Android 构建 JDK") },
                                placeholder = { Text("完整 JDK 目录，macOS 通常为 .jdk/Contents/Home") }, singleLine = true, enabled = !state.busy)
                            OutlinedButton(onClick = { selectPath(true)?.let { settings = settings.copy(javaHome = it) } }, enabled = !state.busy) { Text("选择 JDK") }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(settings.autoGradle, { settings = settings.copy(autoGradle = it) }, enabled = !state.busy)
                            Text("自动检测工程 Gradle", fontWeight = FontWeight.Medium)
                        }
                        if (settings.autoGradle) {
                            Text("优先使用工程 Wrapper，已有缓存会直接复用，缺少时由 Wrapper 下载；无 Wrapper 时查找本地安装目录。", color = colors.secondary, fontSize = 12.sp)
                        } else {
                            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(settings.gradleHome, { settings = settings.copy(gradleHome = it) }, Modifier.weight(1f), label = { Text("Gradle 安装目录") }, singleLine = true, enabled = !state.busy)
                                OutlinedButton(onClick = { selectPath(true)?.let { settings = settings.copy(gradleHome = it) } }, enabled = !state.busy) { Text("选择 Gradle") }
                            }
                        }
                    }
                }
                Section("02", "本地签名") {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(settings.keystore, { settings = settings.copy(keystore = it) }, Modifier.weight(1f), label = { Text("密钥库 JKS / PKCS12") }, singleLine = true, enabled = !state.busy)
                        OutlinedButton(onClick = { selectPath(false)?.let { settings = settings.copy(keystore = it) } }, enabled = !state.busy) { Text("选择文件") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        OutlinedTextField(settings.alias, { settings = settings.copy(alias = it) }, Modifier.weight(1f), label = { Text("密钥别名") }, singleLine = true, enabled = !state.busy)
                        OutlinedTextField(password, { password = it }, Modifier.weight(1f), label = { Text("任务密码（不保存）") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, enabled = !state.busy)
                    }
                    OutlinedTextField(keyPassword, { keyPassword = it }, Modifier.fillMaxWidth(), label = { Text("私钥密码（留空沿用密钥库密码）") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, enabled = !state.busy)
                    OutlinedTextField(settings.channels, { settings = settings.copy(channels = it) }, Modifier.fillMaxWidth(),
                        label = { Text("Walle 多渠道写入（可选，逗号分隔）") },
                        placeholder = { Text("例如：xiaomi,huawei,oppo,vivo（留空仅输出主包）") },
                        singleLine = true, enabled = !state.busy,
                        supportingText = { Text("签名后向 v2/v3 APK Signing Block 写入 Walle 兼容渠道块，不重编译、不破坏签名与 16 KB 对齐；运行期用 ShieldChannel.read() 读取。") })
                    TextButton(onClick = { batchChannelPanel = !batchChannelPanel }, enabled = !state.busy) {
                        Text(if (batchChannelPanel) "收起已有签名包批量写渠道" else "为已有签名 APK 批量写渠道")
                    }
                    if (batchChannelPanel) {
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(batchApkPath, { batchApkPath = it }, Modifier.weight(1f), label = { Text("已签名 APK 文件") }, singleLine = true, enabled = !state.busy)
                            OutlinedButton(onClick = { selectPath(false)?.let { batchApkPath = it } }, enabled = !state.busy) { Text("选择 APK") }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(batchOutputDir, { batchOutputDir = it }, Modifier.weight(1f), label = { Text("渠道包输出目录") }, singleLine = true, enabled = !state.busy)
                            OutlinedButton(onClick = { selectPath(true)?.let { batchOutputDir = it } }, enabled = !state.busy) { Text("选择目录") }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(batchChannels, { batchChannels = it }, Modifier.weight(1f), label = { Text("渠道列表（逗号分隔）") }, placeholder = { Text("xiaomi,huawei,oppo,vivo") }, singleLine = true, enabled = !state.busy)
                            OutlinedButton(onClick = { engine.writeChannels(batchApkPath, batchOutputDir, batchChannels, settings.sdk) },
                                enabled = !state.busy && batchApkPath.isNotBlank() && batchOutputDir.isNotBlank() && batchChannels.isNotBlank()) { Text("生成渠道包") }
                        }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedButton(onClick = { engine.describe(settings) }, enabled = !state.busy && settings.project.isNotBlank()) { Text("检查工程") }
                    Button(onClick = { val chars = password.toCharArray(); val keyChars = (keyPassword.ifBlank { password }).toCharArray(); engine.build(settings, chars, keyChars); chars.fill('\u0000'); keyChars.fill('\u0000'); password = ""; keyPassword = "" }, enabled = !state.busy && settings.project.isNotBlank() && settings.keystore.isNotBlank() && password.isNotBlank()) { Text("开始保护构建") }
                    if (state.busy) { CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp); TextButton(onClick = engine::cancel) { Text("取消任务") } }
                    state.jobDirectory?.let { job -> if (state.outputs.isNotEmpty()) OutlinedButton(onClick = { Desktop.getDesktop().open(job.toFile()) }) { Text("查看 APK 与报告") } }
                }
                state.error?.let { error -> Surface(color = colors.errorContainer, shape = RoundedCornerShape(12.dp)) { SelectionContainer { Text(error, Modifier.padding(16.dp), color = colors.onErrorContainer) } } }
                Section("03", "构建日志与验证") {
                    if (state.outputs.isNotEmpty()) {
                        val channelOutputs = state.outputs.filter { it.parent?.fileName?.toString() == "channels" || ArtifactPipeline.readChannel(it) != null }
                        val summary = if (channelOutputs.isNotEmpty()) "签名、包内完整性与 ${channelOutputs.size} 个 Walle 渠道包校验完成。设备兼容、性能及逆向评估待执行。"
                        else "签名与包内完整性检查完成。设备兼容、性能及逆向评估待执行。"
                        Text(summary, color = colors.primary, fontWeight = FontWeight.Medium)
                    }
                    state.methodVm?.let { coverage ->
                        val protected = coverage["protectedCount"]?.jsonPrimitive?.intOrNull ?: 0
                        val eligible = coverage["eligibleCount"]?.jsonPrimitive?.intOrNull ?: 0
                        val skipped = coverage["skippedCount"]?.jsonPrimitive?.intOrNull ?: 0
                        Text("核心方法覆盖：已保护 $protected · 可保护 $eligible · 跳过 $skipped", fontWeight = FontWeight.Medium)
                        if (coverage["enabled"]?.jsonPrimitive?.booleanOrNull == true && protected == 0) {
                            Text("本次没有方法被 VM 保护，请查看原因并调整保护范围。", color = colors.error)
                        }
                        val methods = coverage["methods"]?.jsonArray ?: JsonArray(emptyList())
                        if (methods.isNotEmpty()) {
                            SelectionContainer {
                                Text(methods.take(50).joinToString("\n") { value ->
                                    val method = value.jsonObject
                                    val status = when (method["status"]?.jsonPrimitive?.content) {
                                        "VM_PROTECTED" -> "已保护"
                                        "VM_ELIGIBLE" -> "可保护"
                                        "VM_SKIPPED" -> "已跳过"
                                        "VM_NOT_SELECTED" -> "未选择"
                                        else -> "待核对"
                                    }
                                    "$status · ${method["location"]?.jsonPrimitive?.content.orEmpty()}" +
                                        (method["reason"]?.jsonPrimitive?.contentOrNull?.let { " · $it" } ?: "")
                                }, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                            }
                            if (methods.size > 50) Text("显示前 50 项，完整列表与原因见任务报告。", color = colors.secondary, fontSize = 12.sp)
                        }
                        state.jobDirectory?.let { job ->
                            TextButton(onClick = { Desktop.getDesktop().open(job.resolve("report.json").toFile()) }) { Text("打开完整方法报告") }
                        }
                    }
                    SelectionContainer {
                        Text(state.logs.takeLast(24).joinToString("\n").ifBlank { "任务开始后在这里显示实际构建进度和诊断信息。" }, Modifier.fillMaxWidth().background(Color(0xFFF1F3EF), RoundedCornerShape(8.dp)).padding(16.dp), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 17.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun SummaryCard(label: String, value: String, modifier: Modifier) {
    Surface(modifier, shape = RoundedCornerShape(12.dp), color = Color.White) {
        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(label, fontSize = 12.sp, color = MaterialTheme.colorScheme.secondary)
            Text(value, fontSize = 15.sp, fontWeight = FontWeight.Medium)
        }
    }
}

@Composable
private fun Section(number: String, title: String, body: @Composable ColumnScope.() -> Unit) {
    Surface(shape = RoundedCornerShape(14.dp), color = Color.White) {
        Column(Modifier.fillMaxWidth().padding(22.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(number, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary, fontSize = 12.sp)
                Text(title, fontWeight = FontWeight.SemiBold, fontSize = 17.sp)
            }
            body()
        }
    }
}

private fun selectPath(directory: Boolean): String? {
    val chooser = JFileChooser().apply { fileSelectionMode = if (directory) JFileChooser.DIRECTORIES_ONLY else JFileChooser.FILES_ONLY }
    return if (chooser.showOpenDialog(null) == JFileChooser.APPROVE_OPTION) chooser.selectedFile.absolutePath else null
}

internal fun writeChannelsCli(signedApk: Path, outputDir: Path, rawChannels: String, sdkOverride: Path? = null): JsonObject {
    val source = signedApk.toAbsolutePath().normalize()
    require(java.nio.file.Files.isRegularFile(source)) { "已签名 APK 不存在：$source" }
    val channels = ArtifactPipeline.parseChannels(rawChannels)
    require(channels.isNotEmpty()) { "渠道列表不能为空" }
    val outDir = outputDir.toAbsolutePath().normalize()
    java.nio.file.Files.createDirectories(outDir)
    val sdk = (sdkOverride ?: Path.of(ProjectSettings().sdk)).toAbsolutePath().normalize()
    val tools = if (sdkOverride != null) findBuildTools(sdk) else runCatching { findBuildTools(sdk) }.getOrNull()
    val javaBin = if (tools != null) resolveBuildJdkHome(detectedBuildJdkHome).resolve("bin/${executable("java")}").toString() else null
    val hasIntegrity = java.util.zip.ZipFile(source.toFile()).use { it.getEntry(ArtifactPipeline.MANIFEST_PATH) != null }
    val stem = source.fileName.toString().removeSuffix(".apk")
    val outputs = buildJsonArray {
        for (channel in channels) {
            val target = outDir.resolve("$stem-$channel.apk")
            ArtifactPipeline.writeChannel(source, target, channel)
            require(ArtifactPipeline.readChannel(target) == channel) { "渠道块回读校验失败：$channel" }
            if (tools != null && javaBin != null) {
                val align = ProcessBuilder(tools.resolve(executable("zipalign")).toString(), "-c", "-P", "16", "4", target.toString())
                    .redirectErrorStream(true).start()
                val alignOut = align.inputStream.bufferedReader().readText()
                require(align.waitFor() == 0) { "16 KB 对齐校验失败（$channel）：$alignOut" }
                val verify = ProcessBuilder(javaBin, "-jar", tools.resolve("lib/apksigner.jar").toString(), "verify", "--verbose", target.toString())
                    .redirectErrorStream(true).start()
                val verifyOut = verify.inputStream.bufferedReader().readText()
                require(verify.waitFor() == 0 && (verifyOut.contains("Verified using v2 scheme (APK Signature Scheme v2): true") ||
                    verifyOut.contains("Verified using v3 scheme (APK Signature Scheme v3): true"))) {
                    "v2/v3 验签失败（$channel）：$verifyOut"
                }
            }
            if (hasIntegrity) ArtifactPipeline.verifyIntegrity(target)
            add(buildJsonObject {
                put("channel", channel)
                put("path", target.toString())
                put("sha256", sha256(target))
                put("signatureVerified", tools != null)
                put("integrityVerified", hasIntegrity)
            })
        }
    }
    return buildJsonObject {
        put("sourceApk", source.toString())
        put("outputDirectory", outDir.toString())
        put("outputs", outputs)
    }
}
