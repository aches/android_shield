# AppShield 模块与本地文件接口

协议版本：1 ｜ 日期：2026-11-07

## 1. 桌面执行接口

接口在 `desktop-app/task` 内实现，Compose 界面直接调用。

```kotlin
interface ShieldEngine {
    suspend fun describe(project: Path, toolchainProfile: String): ProjectProfile
    suspend fun submit(request: BuildRequest, secret: SigningSecret): String
    fun events(taskId: String): Flow<TaskEvent>
    suspend fun cancel(taskId: String): CancelResult
    suspend fun validate(taskId: String, plan: ValidationPlan): String
    suspend fun export(taskId: String, target: Path): ExportResult
}
```

| 操作 | 契约 |
| --- | --- |
| `describe` | 调用独立init画像任务，无需接入插件；返回模块、Variant、工具链、全部模块目录、包含构建和Android外部输入 |
| `submit` | 校验请求与公开签名证书，在任务副本自动接入插件及运行库，固定输入指纹和快照后构建；密码副本由执行器持有到签名结束 |
| `events` | 按 `seq` 顺序读取已保存事件并订阅新事件；订阅者断开后任务继续执行 |
| `cancel` | 返回 `REQUESTED / ALREADY_TERMINAL / NOT_FOUND`；终止结果以任务事件为准 |
| `validate` | 复核最终 APK 哈希，生成新的 validationRunId，对同一产物补做设备与性能验证 |
| `export` | 复核产物摘要，输出 APK、报告和单独的诊断材料目录，返回导出文件及摘要 |

`SigningSecret` 包含密钥库密码、私钥密码的 `char[]`；任务持有可清理副本，原输入由界面在提交完成后清理。

## 2. 任务状态与事件

```text
QUEUED → PREFLIGHT → BUILDING → PACKAGING → SIGNING → VERIFYING → TESTING
                                                               ↓
                                                    READY / PENDING_TESTS

执行阶段 → FAILED
执行阶段 → CANCELLING → CANCELLED
重开时的未结束任务 → INTERRUPTED
PENDING_TESTS → TESTING → READY / PENDING_TESTS / FAILED
```

`READY` 由全部必需检查通过产生。各检查状态为 `PASS / FAIL / PENDING / NOT_APPLICABLE`；适用性和依据保存在验证计划中。缺少设备、逆向评估或性能证据时，产物保留 `PENDING_TESTS`。

事件以 UTF-8 NDJSON 写入，单任务 `seq` 从 1 递增，时间使用 UTC ISO 8601。

```json
{
  "schemaVersion": 1,
  "taskId": "task-001",
  "seq": 18,
  "time": "2026-11-07T08:00:00Z",
  "stage": "VERIFYING",
  "type": "CHECK_FINISHED",
  "code": "STRING_SCAN_PASS",
  "artifactId": "apk-arm64",
  "message": "重点字符串扫描通过",
  "detailsPath": "validation/static-checks.json"
}
```

事件种类：`STATE_CHANGED / STAGE_STARTED / PROGRESS / LOG / CHECK_FINISHED / ERROR`。状态变更先落盘再广播；重放按已提交的完整行读取，阶段进度使用已完成项/总项计数。

## 3. 构建请求与快照

`snapshot.json` 采用下列结构；桌面入队时解析路径、填入公开证书并固定内容。示例摘要均为格式示意值。

```json
{
  "schemaVersion": 1,
  "taskId": "task-001",
  "projectDirectory": "/projects/sample",
  "applicationModule": ":app",
  "variant": "prodRelease",
  "ownedModules": [":app", ":rules"],
  "toolchainProfile": "android-agp811",
  "sourceSha256": "1111111111111111111111111111111111111111111111111111111111111111",
  "dependencySha256": "2222222222222222222222222222222222222222222222222222222222222222",
  "protection": {
    "r8": true,
    "includePackages": ["com.example.app.core", "com.example.rules"],
    "compatibilityFile": "shield/compatibility.json",
    "requiredStrings": [{
      "assetId": "rule-001",
      "sha256Utf16Be": "3333333333333333333333333333333333333333333333333333333333333333"
    }],
    "removeLogCalls": ["android/util/Log.d(Ljava/lang/String;Ljava/lang/String;)I"],
    "nativeTargets": [{
      "module": ":rules",
      "target": "rules",
      "exportList": "shield/rules.exports"
    }],
    "integrity": {
      "entries": ["lib/*/librules.so", "assets/rules/*.bin"],
      "expectedSignerSets": [{
        "minApi": 19,
        "maxApi": 2147483647,
        "sha256": ["4444444444444444444444444444444444444444444444444444444444444444"]
      }]
    }
  },
  "signing": {
    "keystorePath": "/keys/release.jks",
    "alias": "release",
    "lineagePath": null
  },
  "validationPlanFile": "shield/validation.json"
}
```

| 字段 / 规则 | 约束 |
| --- | --- |
| 版本 | `schemaVersion=1`；解析器对未知版本、未知字段和枚举值给出配置错误 |
| 路径 | `projectDirectory`为自动工程副本的绝对路径；原目录和镜像映射记录在`diagnostics/workspace.json`；规则相对副本解析；产物路径相对任务目录解析 |
| 源码指纹 | 桌面自动接入对复制的原工程/外部输入文件按原绝对路径排序计算SHA-256，排除构建缓存/产物及Git；复制前后与交付前核对 |
| 依赖指纹 | 绑定 Gradle 依赖锁、verification metadata、插件及运行库版本 |
| 保护选择 | 包名按点分段前缀匹配；类、方法及注解匹配格式由兼容配置声明 |
| 模块变体 | 可选 `moduleVariants` 为模块路径到Variant名称的对象，键须属于 `ownedModules`，应用项须与 `variant` 一致；省略时各模块沿用 `variant`。自动接入按相同buildType及库的flavor维度唯一匹配，例如app/xiaomiRelease对应无渠道库/release；不支持的回退或歧义明确失败 |
| 字符串 ID | assetId 唯一；摘要按原始 UTF-16 大端码元字节计算 |
| Kotlin库常量 | 自有库带Kotlin元数据的static final字符串ConstantValue保留编译期ABI，报告`PRESERVED/KOTLIN_COMPILE_TIME_CONSTANT`；消费方被内联的字符串仍按选择范围变换。不得将此类字段声明计为已加密，最终DEX残留需独立核对 |
| 签名集合 | 按 API 区间匹配完整当前签名者集合；区间连续且唯一，集合按小写摘要排序比较 |
| 配置摘要 | 对已固定 `snapshot.json` 原始字节计算 SHA-256，保存在 state、索引与报告中 |

兼容文件条目包含 `selector`、`action`、`reason` 和 `testCaseIds`。动作分别为 `KEEP_NAME`、`KEEP_MEMBER`、`PRESERVE_STRING`、`PRESERVE_LOG_RETURN`，每条规则绑定具体类/成员或资产 ID。

自动接入快照的`dependencySha256`绑定`diagnostics/workspace.json`，其中包含随包插件classpath与运行库的摘要。运行时通过`-Pappshield.workspaceFile=<manifest>`及临时init脚本在副本生效，不改原配置或增加业务仓库；关闭本次配置缓存。签名报告增加`integration.mode=AUTOMATIC_WORKSPACE`、`sourceUnchanged`与模块结果。副本在所有终态清理，诊断与制品保留；重新构建会从原目录创建新副本。

副本实际位置由`workspace-location.json`记录；任务根含空白时可位于系统无空格临时根，`workspaceDirectory`同步写入诊断。删除前核对随机归属token，清理后删除位置指针。所有APK和日志仍遵循原任务目录边界。Tooling API外层异常会提取编译器/构建失败段落后显示，原始异常链仍保留。

实验字段 `protection.promptInjection` 为可选对象，仅允许 `enabled`（必填布尔值）和 `text`（字符串）。开启时 `text` 必填、非空白且不超过 8192 UTF-8 字节；省略对象或 `enabled=false` 不生成实验类或 asset。该字段仅用于本地 Prompt Injection 对照实验，不作为已验证保护能力。

实验字段 `protection.methodVm` 为可选对象，允许 `enabled`（布尔值，默认false）与 `selectors`（非空字符串数组，默认 `["*"]`）。选择器支持自有类、末尾 `*` 前缀和 `类#方法(JVM描述符)`；精确选择未保护或启用后零覆盖使构建失败。桌面持久化字段为 `methodVm` 和 `methodVmSelectors`（逗号/换行分隔）。

构建索引、任务状态与最终报告含 `methodVm.enabled/protectedCount/eligibleCount/skippedCount/methods`；逐方法记录 `location/status/reason`，成功记录 `protocolVersion/programSha256`。该统计来自ASM变换，独立最终DEX检查与设备验收另行记录。支持范围、JNI契约与执行预算见 [整数VM协议](docs/INTEGER_VM_V1.md)。

## 4. Gradle 插件接口

插件 ID：`com.appshield.android`；应用和一方 Android library 模块使用同一插件。

```kotlin
appShield {
    enabledVariants.set(setOf("prodRelease"))
    configFile.set(layout.projectDirectory.file("shield/project.json"))
}
```

`-Pappshield.taskFile=<absolute-path>` 提供本次只读快照。`project.json` 保存可编辑工程配置，桌面将它与工具链、签名公钥、源码指纹合成为快照；任务文件优先。

桌面工程设置 `autoGradle=true` 为默认值：按工程Wrapper原配置选择发行版；无Wrapper时查找本地安装与缓存，多个版本有歧义时要求手动选择。`autoGradle=false` 使用`gradleHome`对应的实际发行版版本，不强制8.13。`autoJava=true`按工程JDK配置与Gradle运行兼容性选择完整JDK，`false`校验手动`javaHome`。实际Gradle/AGP/Kotlin/JDK/R8写入画像和构建索引，快照`toolchainProfile`使用`android-agp-<实际AGP版本>`。

客户端工程检查调用临时init脚本的`:appShieldInspectProject`，无需应用加固插件，输出`modules[].appShieldApplied`与真实版本；此调用显式关闭按需配置和配置缓存。保护构建仍要求接入插件，当前保护接口适配AGP7.3–8.x，其他接口族明确诊断，不改写项目版本。

| 插件任务 | 输入 | 输出 |
| --- | --- | --- |
| `appShieldDescribe` | 工程与工具链 | `project-profile.json` |
| `appShieldPrepare<Variant>` | 快照、兼容规则 | 有效 R8 规则、字符串材料、生成配置 |
| `appShieldBuild<Variant>` | 准备结果、源码、依赖 | 标准 AGP APK、mapping、变换清单、构建索引 |

插件任务通过 Provider 与标准编译/打包任务连接。声明配置、规则、材料、工具版本等输入，以及生成文件、索引等输出。编译前生成模块材料类，编译后由 ASM 生成密文并注入解密调用；相同输入的变换清单与密文保持一致。

### 构建索引 `build-index.json`

| 字段 | 类型 | 内容 |
| --- | --- | --- |
| schemaVersion / taskId / configSha256 | int / string / hex64 | 契约版本及配置身份 |
| applicationId / variant / versionCode | string / string / long | 实际应用与 Variant 身份 |
| toolchain | object | Gradle、AGP、Kotlin、R8、JDK、NDK 实际版本 |
| sourceSha256 / dependencySha256 | hex64 | 本次实际构建输入 |
| outputs[] | array | APK 路径、输入哈希、minSdk、versionCode、ABI/density 过滤器、独立安装标识 |
| mappingPath | string | 当前 Variant 的映射文件 |
| nativeSymbols[] | array | 模块、ABI、SO、build ID、符号及导出规则摘要 |
| transformationManifestPath | string | 资产 ID、方法位置、处理结果与兼容原因 |

## 5. APK 内完整性契约

路径：`assets/appshield/integrity-v1.json`。

```json
{
  "schemaVersion": 1,
  "taskId": "task-001",
  "applicationId": "com.example.app",
  "versionCode": 101,
  "configSha256": "5555555555555555555555555555555555555555555555555555555555555555",
  "entries": [{
    "path": "lib/arm64-v8a/librules.so",
    "size": 65536,
    "sha256": "6666666666666666666666666666666666666666666666666666666666666666"
  }]
}
```

条目按 ZIP 路径排序；生成器检查匹配数量、路径唯一性和实际字节数。每个 ABI APK 单独解析条目并生成清单。

Android 运行库提供以下公开入口：

```java
public final class ShieldIntegrity {
    public static IntegrityReport inspect(Context context, long timeoutMs);
}
```

自动接入为Manifest每个声明进程生成非导出启动Provider，通过`ShieldStartup.requireClean(Context)`在工作线程检查，并最多等待2100ms；仅CLEAN放行，其余状态、异常、取消与等待超时拒绝启动。isolatedProcess/useAppZygote服务当前明确报不支持；Application.attachBaseContext及更早静态初始化不在门禁之后。独立调用方在工作线程执行。`IntegrityReport` 包含 `status`、`reasonCodes`、`elapsedMs`、`checkedEntries`、`failedEntryIds`，状态和原因约定如下：

| 状态 | 原因码示例 |
| --- | --- |
| CLEAN | CHECKS_PASSED |
| SUSPICIOUS | CERTIFICATE_MISMATCH、ENTRY_MISSING、ENTRY_HASH_MISMATCH |
| FAILED | CONFIG_INVALID、APK_READ_FAILED、CRYPTO_FAILED |
| TIMEOUT | CHECK_TIMEOUT |

新变换使用 `ShieldStrings.decodeMaterial(payload,mask,share,context)`，密钥由构建端按记录派生后拆为两个份额；模块主密钥不进入调用，旧三参数入口保留兼容。份额仍可离线重建。接口传递加密记录、材料和上下文；输出保持 UTF-16 码元和字面量 intern 语义。两种格式均为AES/GCM/NoPadding、256位密钥、12字节nonce、128位标签；nonce由独立种子通过HMAC-SHA-256绑定协议版本、记录与明文摘要并检测冲突。minSdk21+模块使用v1外部AAD；19/20模块自动使用带`2:`前缀的v2，其认证明文为4字节大端上下文长度、上下文、原UTF16码元。v2先验证GCM标签，再解释并匹配上下文，兼容旧Provider的IvParameterSpec和缺失的AAD SPI。缓存身份包含协议版本；原v1解码保留。新签名策略覆盖API19起，旧21策略在19/20上无匹配证书区间时失败。

## 6. 验证与报告

`ValidationPlan` 包含必需用例 ID、适用条件、设备要求、测试 runner、性能预算和逆向资产目标。每次执行写入独立 `validation/<validationRunId>/`。

| 记录 | 必需字段 |
| --- | --- |
| 设备 | serial、manufacturer、model、fingerprint、api、abi、pageSize |
| 用例 | caseId、artifactId、APK 哈希、设备标识、状态、开始/结束时间、证据路径 |
| 性能 | 配对样本、有效轮次、基线/加固原始值、p50/p95、增量及门槛 |
| 逆向 | 资产、工具版本、基线种类、分析人、预算、定位/恢复用时、恢复程度与证据 |
| 适用性 | 判定值、工程证据、规则 ID及版本 |

`report.json` 至少包含：

- `identity`：应用、源码、依赖、配置、工具链身份。
- `artifacts[]`：最终 APK、过滤器、证书、哈希、mapping 与 Native build ID。
- `protection[]`：资产、处理状态、变换版本、扫描结果与理由。
- `checks[]`：静态、完整性、运行、性能、逆向、桌面平台的结果与证据。
- `delivery`：`READY / PENDING_TESTS / FAILED`、待完成项及失败项。

Prompt Injection 首版额外记录 `experimental`、`promptInjection.enabled`。开启时每个 `artifacts[].promptInjection` 包含 `markerPresent`、`textSha256`、`assetPath`、`className`、`dexEntries`，以及均为 `NOT_EVALUATED` 的 `markerRead`、`effectiveness`；`PROMPT_INJECTION_PAYLOAD=PASS` 只表示最终 APK 中的文本存在性核对通过，不计入逆向效果结论。

汇总规则：必需项 FAIL → FAILED；必需项 PENDING → PENDING_TESTS；必需项均 PASS 且适用性完备 → READY。APK、配置或源码摘要变化时，生成新的关联记录并重新执行对应检查。

## 7. 错误码

| 错误码 | 含义 | 处理动作 |
| --- | --- | --- |
| CONFIG_INVALID | 配置字段、规则或版本错误 | 标记字段路径和修正要求 |
| TOOLCHAIN_MISMATCH | 工具链与配置不匹配 | 展示实际版本和目标组合 |
| DEPENDENCY_MISSING | 离线依赖缺失 | 列出坐标与缓存导入入口 |
| PROJECT_CHANGED | 排队期间工程输入变化 | 刷新指纹并创建新任务 |
| PROJECT_LOCKED | 工程存在活动构建锁 | 展示占用任务 |
| TRANSFORM_FAILED | 字节码变换失败 | 定位模块、类、方法与变换器 |
| PROTECTION_INCOMPLETE | 必需资产覆盖不足或明文残留 | 显示资产和产物位置 |
| NATIVE_INCOMPATIBLE | ABI、导出、加载或页大小校验失败 | 展示 SO、ABI 和检查结果 |
| APK_STRUCTURE_INVALID | APK 条目、元数据或对齐异常 | 保留构建与派生输入，重做对应步骤 |
| SIGNING_FAILED | 密钥读取、密码或签名失败 | 展示密钥库/别名诊断并重新输入密码 |
| ARTIFACT_CHANGED | 最终产物哈希变化 | 使旧验证关联失效并重新验证 |
| DEVICE_UNAVAILABLE | 验证设备断开或不匹配 | 保留待验证结果并重新选择设备 |
| VALIDATION_FAILED | 用例或性能门槛失败 | 展示用例、数据和证据 |
| IO_FAILED | 磁盘、权限或文件锁异常 | 标记路径和系统错误 |
| TASK_INTERRUPTED | 执行异常中断 | 保留材料并创建重试任务或继续产物验证 |

错误对象统一为 `code / stage / message / location / evidencePath / retryable`。界面使用中文消息，日志与协议使用稳定错误码。
