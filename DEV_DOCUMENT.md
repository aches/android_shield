# AppShield 桌面客户端研发技术方案

版本：1.0 ｜ 日期：2026-11-07 ｜ 研发入口：M01

需求依据：[简版方案](AppShield_Android_桌面加固工具_简版方案_V1.1.md)。接口与文件格式见 [AppShield_API.md](AppShield_API.md)，工程规则见 [AppShield_STYLE.md](AppShield_STYLE.md)。

## 1. 交付目标

| 交付项 | 要求 |
| --- | --- |
| Windows 客户端 | Windows 10 22H2、Windows 11 x64，交付 MSI |
| macOS 客户端 | macOS 13 及以上，分别交付 arm64、x64 DMG |
| Android 加固 | 源码工程接入、R8、字符串保护、信息清理、Native 符号治理、完整性检查 |
| 本地交付 | APK 对齐、签名、验签、安装升级验证、报告与诊断材料导出 |
| 质量门槛 | 加固覆盖、兼容性、性能和双桌面平台验收共同决定可交付状态 |

## 2. 工程与版本基线

下表作为 M01 的构建验证输入；验证后将精确发行版、下载摘要和依赖解析结果写入 `toolchains.lock.json` 与 Gradle 锁文件。

| 项目 | 研发基线 |
| --- | --- |
| 桌面语言与 Compose Compiler 插件 | Kotlin 2.2.21，两者版本一致 |
| 桌面界面 | Compose Desktop 1.9.3 |
| 桌面运行环境 | JDK 21 LTS，安装包携带对应架构裁剪运行时 |
| AppShield自身构建 / Tooling API | Gradle 8.13 / Tooling API 8.13 |
| 加固插件编译 | Kotlin 1.9.22、语言/API 1.6、JVM 11；依赖AGP 7.3.1公共API |
| 业务工程构建 | 沿用各自Wrapper、AGP、Kotlin和NDK；当前保护接口适配AGP 7.3–8.x，R8沿用对应AGP版本 |
| 已验证Gradle样例 | 7.4、7.6.3、8.2.1、8.13、8.14.2；组合证据见IMPLEMENTATION_STATUS.md |
| Android 运行库 | JDK 17编译Java 8字节码、minSdk 19，生成AAR，避免JDK21枚举参数元数据触发旧R8问题；API19/20使用兼容GCM认证帧 |
| Native 样例 | NDK 28.2.13676358、CMake 3.22.1 |
| 整数方法VM运行库 | NDK 25.2.9519653、CMake 3.22.1；预编译四ABI，32位最低API19、64位API21 |
| 字节码工具 | ASM 9.7.1，core/tree/analysis/util 使用相同版本 |
| 自动化测试 | JUnit 5、Gradle TestKit、Android instrumentation、Compose UI Test |

AGP 与 Kotlin 的版本组合依据官方兼容表确定；桌面 JVM 与目标工程 JDK 分开配置。[AGP 基线](https://developer.android.com/build/releases/agp-8-11-0-release-notes)、[Kotlin 兼容表](https://kotlinlang.org/docs/gradle-configure-project.html)、[Compose 1.9.3](https://github.com/JetBrains/compose-multiplatform/releases/tag/v1.9.3)

```text
desktop-app/          桌面界面、本地任务、产物处理、签名与测试
shield-gradle-plugin/ 工程扫描、规则生成、字节码保护、构建索引
shield-runtime/       字符串解密、签名与文件完整性检查
samples/              Java、Kotlin 多模块、Native 综合样例
schemas/              配置、构建索引、报告的 JSON Schema
compatibility/        工具链与设备清单、回归用例、逆向任务
```

`desktop-app` 内按 `ui`、`task`、`process`、`artifact`、`validation` 包组织。模块边界对应桌面执行、构建期处理、Android 运行期三个稳定职责。

## 3. 本地执行架构

```mermaid
flowchart TD
    UI[Windows / macOS 客户端] --> Q[本地顺序任务]
    Q --> P[工程预检与配置快照]
    P --> G[Gradle 插件保护构建]
    G --> A[未签名 APK 与构建索引]
    A --> I[完整性清单与 APK 派生副本]
    I --> S[对齐 / 本地签名 / 验签]
    S --> V[保护检查与运行验证]
    V --> C{全部验收通过}
    C -->|通过| R[可交付 APK 与报告]
    C -->|缺少验证| W[待验证产物]
    C -->|检查失败| F[失败项与诊断材料]
```

桌面通过进程内 `ShieldEngine` 调用本地功能，以 Gradle Tooling API 执行插件任务，通过任务目录中的版本化 JSON 交换构建结果。[Tooling API](https://docs.gradle.org/current/userguide/tooling_api.html)

构建JDK与桌面运行时分别选择。客户端检测完整JDK的java/javac及release版本信息，规范化macOS bundle、bin和启动器输入，检查工程、构建和签名统一使用规范化路径。打包精简运行时不能作为构建JDK候选；旧配置失效时重新检测，手工路径错误时显示实际路径和修正说明。

Gradle默认按选定工程的Wrapper配置解析，切换工程后更新来源提示，检查/构建前重新读取。Tooling API使用 `useBuildDistribution()` 保留Wrapper配置与缓存语义，不限制发行版必须为8.13。无Wrapper时查找工程本地发行版、已有配置及已完成缓存；多个版本无法确定时要求明确选择。手动目录从实际gradle-core JAR识别版本，不从目录名字猜测。

`autoJava`默认开启，优先读取工程JDK配置并筛选能运行对应Gradle的完整JDK；例如Gradle7.6.3/8.2.1不使用JDK21。工程画像使用独立init脚本，不要求预先接入AppShield插件；画像调用临时关闭按需配置和配置缓存以完整探测模块，不改写工程文件。保护构建前复核真实AGP及接入状态，配置快照记录实际AGP标识。已验证组合与其他组合分开记录，AGP7.3以下或9.x保护接口尚未适配时给出诊断。

### 3.1 工程接入

1. 将插件和运行库发布到客户端携带的本地 Maven 目录，同时提供依赖缓存包及摘要清单。
2. 为应用模块、选定的一方 Android library 模块生成插件接入补丁，界面展示变更并执行一次性应用。
3. 独立 `appShieldInspectProject` 画像输出真实工具链、Android模块和Variant及加固插件接入状态；插件自己的 `appShieldDescribe` 继续可用。
4. 选择原有 Release Variant，保存源码指纹、依赖锁摘要和原始正式构建基线。
5. 每次任务把解析后的配置写入只读 `snapshot.json`，以其原始字节 SHA-256 标识本次配置。

### 3.2 Gradle 接入点

桌面默认自动接入：独立画像读取所有工程目录、包含构建及Android外部输入，再复制当前工作内容到任务`workspace/`；同一文件系统按共同父目录镜像以保留相对引用并缩短Windows构建路径。外部兄弟模块连同共享脚本复制，已识别的绝对输入路径仅在副本构建配置中重定位。工作副本不保留指向原工程的软/硬链接。

临时init脚本通过Gradle托管的buildscript文件classpath加载随包插件及Maven运行依赖（排除Gradle API、内置Groovy等发行版文件），依附原工程自己的AGP。应用使用随包AAR，自有库使用classes.jar编译依赖；无需增加业务仓库。已有接入复用。调用仅临时关闭配置缓存，原Wrapper/AGP/Kotlin与配置文件保持。

锁位于客户端`locks/`，复制及交付前核对原工程和外部输入指纹；副本在成功、失败、取消后清理，崩溃残留下次启动清理。任务路径有空白字符时，副本使用无空白临时根目录，兼容拼接路径的旧CMake参数；`workspace-location.json`记录随机归属token，删除外部目录前核对根标记。Windows外部副本限制ACL为所有者。`diagnostics/workspace.json`记录实际副本根、原始/副本路径、输入摘要、工具摘要与重定位文件；`auto-integration.json`记录各模块实际插件与运行库接入结果。CMake宏与Native target继续显式适配。整数方法VM首版可在任务副本自动接入，支持范围和执行预算见[整数VM协议](docs/INTEGER_VM_V1.md)。

Gradle Tooling API异常向界面传播前，从输出提取编译器错误和`What went wrong`段；保留原始异常链及完整日志，不把包含Wrapper下载URL的外层连接错误当作网络诊断。

| 接入点 | 实施内容 |
| --- | --- |
| `finalizeDsl` | 读取本次选定模块/构建类型；开启 R8；设置本次调用的未签名输出配置 |
| `onVariants` | 按实际 Variant 注册任务、生成源码和保护规则 |
| Instrumentation API | 每个接入的一方模块使用 `InstrumentationScope.PROJECT`，按包/类/注解筛选；对变更方法配置帧计算并校验栈 |
| Generated Sources / Artifacts | 接入签名预期值与 consumer rules，声明加密材料文件的输入输出依赖 |
| `SingleArtifact.APK` | 获取 APK 目录，通过 `BuiltArtifactsLoader` 读取每个 APK 的过滤器、版本及路径 |
| `OBFUSCATION_MAPPING_FILE` | 保存与当前 Variant 绑定的混淆映射 |

使用 AGP 公开 API 接入字节码与产物。[字节码 API](https://developer.android.com/build/releases/gradle-plugin-api-updates)、[APK 目录契约](https://developer.android.com/reference/tools/gradle-api/8.11/com/android/build/api/artifact/SingleArtifact.APK)、[产物元数据](https://developer.android.com/reference/tools/gradle-api/8.11/com/android/build/api/variant/BuiltArtifactsLoader)

加固调用通过 `-Pappshield.taskFile=<snapshot.json>` 激活。插件在内存中清空目标应用 `defaultConfig`、flavor 和目标 buildType 的签名配置，校验最终 Variant 的签名状态；沿用原 Variant 的源码、资源、Manifest 和依赖选择。插件把接入模块的构建目录指向本次任务目录。

每个任务输出 `build-index.json`，桌面引擎按索引处理派生副本，保留 AGP 原始输出及元数据。M02 验证 flavor 签名继承、资源覆盖、ABI 多 APK、配置缓存和增量构建。

## 4. 加固实现

### 4.1 R8 与保留规则

- 在选定构建类型合并优化规则与业务保留规则，启用名称混淆、裁剪和优化。
- 按反射入口、序列化字段、JNI 名称绑定、WebView 桥、Manifest 组件和第三方回调维护精确规则。
- 为每条规则保存来源和用途，输出保留类/方法数量及相对正式基线的变化。
- 保存 `mapping.txt`、有效规则和源码指纹，使用测试异常完成反混淆验证。
- 生成的解密调用按稳定调用关系处理；Android 运行库提供 consumer rules。

R8配置使用AGP 7.3–8.x共有的DSL和公共接口，具体R8版本随业务工程的AGP保持。[官方配置](https://developer.android.com/topic/performance/app-optimization/enable-app-optimization)

### 4.2 字符串保护

| 阶段 | 实施内容 |
| --- | --- |
| 选取 | 包/类/方法注解生成保护集合；逐条记录字符串所在方法、用途和兼容规则 |
| 编码 | 按 Java UTF-16 码元生成字节，完整保留空字符、代理对和单独代理码元 |
| 加密 | AES-256-GCM；每模块、每任务生成密钥与 nonce 种子，以协议版本、记录 ID 和明文摘要派生 12 字节 nonce，检测重复，使用 128 位认证标签；API19/20把上下文放入认证明文帧，21+使用原外部AAD |
| 绑定 | AAD 包含协议版本、任务标识、模块标识和字符串记录 ID |
| 变换 | 将选定 `LDC` 替换为密文、密钥及AAD的十六进制参数，调用 `ShieldStrings.decode(payloadHex, keyHex, aadHex)` |
| 生成 | 准备任务生成模块材料文件；ASM 阶段按类名、方法描述符、指令位置建立记录 ID 并产生密文 |
| 解密 | 恢复 UTF-16 码元并 `intern()`；LRU 缓存按模块、记录 ID 与密文摘要区分，限制 256 项 / 128 KiB |
| 验证 | 检查变换清单、字节码结构、R8 后 DEX 及最终 APK 的明文残留 |

当前实现按任务、模块和记录位置派生密钥，将两个材料份额作为调用参数分发，模块主密钥留在构建侧。份额仍可离线重建，字符串保护的验收目标是静态明文隐藏与定位成本提升。运行库的解密入口使用平台密码 API，接收密文、材料和记录上下文，支持在类静态初始化期间调用。材料准备任务先于变换，密文生成发生于编译后的 ASM 阶段，两阶段以不可变材料文件衔接。

对 `static final String` / Kotlin `const val`，处理声明字段的 `ConstantValue` 和已内联到选定消费方的 `LDC`；声明字段改为静态初始化赋值。对注解值、反射和序列化稳定名称建立显式兼容条目，并在报告中记录。目标明文在最终制品扫描中残留时返回对应失败项。

nonce 使用独立种子的 HMAC-SHA-256 结果截取 12 字节，输入绑定协议版本、记录 ID 和明文摘要；同一密钥的 nonce 冲突返回变换错误。ASM 重新生成常量池以清理已替换明文，变换标记用于幂等校验。密文常量按 8 KiB 分片，生成方法预算设为 32 KiB，并检查变换后方法和常量池上限。密钥与种子作为任务派生输入保存到本地重建材料目录，配置摘要、工具版本和材料摘要共同参与缓存键。

静态扫描分别解析 DEX 字符串池、资源字符串池、SO 数据及选定 assets，并按相应编码还原后比较目标值；输出命中条目和资产 ID。变换覆盖清单由独立检查任务从实际字节码/产物收集，缓存与增量构建执行同一套覆盖核对。

### 4.3 信息清理

- 通过构建配置关闭调试入口，并检查最终 Manifest 的 `debuggable` 与测试标记。
- 为自有日志配置具体调用签名；对 void 或返回值已丢弃的调用替换为消耗已计算参数的栈操作，保持参数求值和副作用顺序；被使用的返回值按兼容规则处理。
- 按配置清理测试资源、样例文件和内部说明，处理后校验引用及应用关键路径。
- 扫描日志文本、测试标识、源码路径和诊断资源，输出残留位置及规则来源。

### 4.4 Native 符号治理

1. 在自有 CMake target 配置 `-fvisibility=hidden` 与链接 version script。
2. 按实际 JNI 注册方式和 SO 间依赖维护导出清单；动态注册场景保留 `JNI_OnLoad`，名称注册场景保留对应 JNI 名称。
3. 从未剥离 SO 生成独立调试符号，对分发 SO 执行工具链的符号剥离，保存 ELF build ID 和 ABI 索引。
4. 校验最终动态导出、JNI 调用、SO 依赖解析、ELF LOAD 对齐与打包对齐。
5. 在 4 KB、16 KB 环境安装运行并执行 Native 核心用例。

Native 清单包含 target、ABI、未剥离文件、最终 SO、build ID、符号文件和导出规则摘要。[符号可见性](https://developer.android.com/ndk/guides/symbol-visibility)、[16 KB 适配](https://developer.android.com/guide/practices/page-sizes)

### 4.5 完整性与最终 APK

1. 签名前从密钥库读取公开证书，生成按系统版本区间匹配的预期签名者集合，编译进当前应用。
2. 从 AGP APK 索引逐一取得未签名 APK，对最终 `lib/<abi>/*.so` 和选定 `assets/` 条目计算 SHA-256。
3. 生成 `assets/appshield/integrity-v1.json`，记录应用标识、任务标识、配置摘要和条目哈希。
4. 写入派生 APK，维护 ZIP 条目压缩方式、CRC、长度和唯一性；DEX 与 `resources.arsc` 保持原始条目内容。
5. 执行 `zipalign -P 16 -f 4`，本地签名后执行 `zipalign -c -P 16 4` 与 `apksigner verify --verbose --print-certs`。
6. 重读最终 APK，核对清单、条目哈希、证书、ABI、映射和最终文件 SHA-256，生成最终产物索引。

哈希对象按明确路径选择，完整性清单与签名信息单独管理。每个独立可安装的 ABI APK 都生成自己的清单和验证记录。签名遵循先对齐、后签名的工具要求。[签名顺序](https://developer.android.com/tools/apksigner)

运行库通过后台调用读取当前安装 APK 的指定 ZIP 条目。API 28 及以上读取 `SigningInfo`，较低系统读取兼容签名字段；当前签名者以完整集合匹配，轮换历史用于升级链验证。[签名信息 API](https://developer.android.com/reference/android/content/pm/SigningInfo)

完整性检查返回 `CLEAN / SUSPICIOUS / FAILED / TIMEOUT`、原因码与耗时。使用 64 KiB 分块读取并检查取消/超时；默认预算 2000 ms，按应用文件规模配置。缓存以当前安装版本、APK 文件标识和配置摘要为键。

### 4.6 AI 逆向 Prompt Injection 实验首版

桌面提供默认关闭的实验开关和可编辑文本；配置为 `protection.promptInjection = {"enabled": true, "text": "..."}`，开启时文本非空且最多 8192 UTF-8 字节。省略配置或设置 `enabled=false` 不生成实验内容。

仅应用模块生成 `com.appshield.generated.ShieldAnalysisNotice.TEXT` 和 `assets/appshield/ai-analysis-notice.txt`，不改变业务调用路径。提示类使用定向 R8 keep，沿用 generated 包的字符串变换排除规则；assets 经 AGP 打包后加入现有完整性清单和最终签名。Library 不重复生成实验类。

桌面在签名后核对 asset 原始字节及 DEX 中的类描述符、完整 MUTF-8 文本，记录文本摘要与命中的 DEX 路径。此处是定向存在性扫描，不是模型读取证明。实验包标记 `experimental=true`、保持 `PENDING_TESTS`；AI 读取和效果字段为 `NOT_EVALUATED`。首版仅用于用户授权的本地测试，使用测试签名，不提供自动模型评测或生产发布能力。

## 5. 本地任务、签名与存储

### 5.1 任务执行

- 使用单个顺序执行队列，同一工程目录持有跨进程文件锁；入队时固定配置快照，执行时复核源码和依赖指纹。
- Gradle Tooling API使用工程Wrapper或已校验的本地Gradle目录，配置Android JDK与Gradle用户目录，传入任务文件参数。Wrapper发行版和工程依赖已有缓存时可在本地完成；缺失时由对应构建工具解析下载。
- `zipalign`、ADB、签名 JVM 通过 `ProcessBuilder(List<String>)` 调用；Gradle 使用 cancellation token，其他进程按当前任务持有的进程句柄取消。
- 同时消费标准输出和错误输出；记录退出码、阶段、错误码与日志位置。
- 取消先请求正常终止，5 秒后清理任务专属残留子进程；任务目录内的半成品按阶段保存。
- 客户端重开时将未结束任务转为 `INTERRUPTED`；重建创建新任务，已签产物可按原哈希继续验证。

### 5.2 签名材料

- 支持 JKS、PKCS12；本地配置记录路径、别名、公开证书和签名 lineage 路径。
- 密码以 `char[]` 保存在当前任务内存；签名子 JVM 通过 stdin 接收，结束后清理输入缓冲。
- 签名调用使用 SDK `lib/apksigner.jar` 与配置的 JDK，签名方案随 APK 的 minSdk 和 lineage 计算。
- 对历史正式 APK 执行证书与安装升级配对验证，报告绑定最终证书集合和 APK 哈希。

### 5.3 文件布局

Windows 使用 `%LOCALAPPDATA%/AppShield`，macOS 使用 `~/Library/Application Support/AppShield`。

```text
config/                  工具路径、工程列表、界面设置
toolchains/              版本锁、工具校验摘要、本地 Maven 与缓存
jobs/<taskId>/
  snapshot.json          本次输入快照
  state.json             当前状态，临时文件写入后原子替换
  events.ndjson          递增序号事件日志
  workspace/             自动接入工程镜像；终止后删除，下次启动清理异常残留
  workspace-location.json 实际副本位置与归属token；可指向无空格临时根，清理后删除
  work/                  模块构建、派生 APK、对齐中间件
  rebuild/               字符串派生材料与摘要，使用当前用户权限
  diagnostics/           mapping、Native 符号、脱敏日志、工作区与自动接入证据
  artifacts/             最终签名 APK、最终产物索引
  validation/            每次验证的设备、用例、证据和结果
  report.json            机器可读报告
  report.md              可读报告
```

## 6. 桌面界面与安装包

| 页面 | 实施内容 |
| --- | --- |
| 工程 | 工程导入、工具链检查、模块/Variant 选择、源码基线 |
| 加固配置 | 保护范围、字符串条目、兼容规则、Native target、完整性路径与签名 |
| 任务 | 队列、阶段进度、实时日志、取消、失败定位、重新构建 |
| 验证与结果 | 保护覆盖、设备用例、性能、逆向结果、待验证项和产物导出 |

界面状态使用 StateFlow，构建与文件处理在后台执行；阶段进度由实际事件驱动。键盘导航、文件选择、系统深浅模式、125%/150%/200% 缩放和中文字体列入桌面验收。

Windows MSI 在 x64 Windows 构建并进行代码签名；macOS arm64、x64 分别使用同架构 JDK/Skiko 构建 DMG，并验证签名、公证和安装升级。各安装包携带匹配架构的 JVM 与插件制品。[官方打包方式](https://kotlinlang.org/docs/multiplatform/compose-native-distribution.html)

桌面平台结果按客户端版本形成工具发行验收记录；每次 Android 加固任务绑定所用客户端版本及其认证记录，并执行当前应用的保护与运行验证计划。

## 7. 兼容矩阵与验证

| 矩阵 | 首轮覆盖 |
| --- | --- |
| 桌面 | Windows 10 22H2 / Windows 11 x64；macOS 13 / 14 / 当前发布版本，arm64 与 Intel 实机 |
| 路径与进程 | 中文、空格、长路径、Unicode 规范化、文件锁、权限不足、取消、异常退出后恢复 |
| 工程结构 | Java 单模块；Kotlin 多 library / 多 flavor；JNI 与资源综合工程 |
| 编译 | 基线版本；全量、增量、配置缓存复用、缓存失效、重复变换 |
| 字符串语义 | 空串、中文、NUL、emoji、单独代理码元、超长文本、静态初始化、跨模块 const 内联、`==`、switch/when |
| 稳定入口 | 反射、JSON 序列化、JNI 名称注册/动态注册、WebView JS 桥、推送等实际 SDK 回调 |
| Android 系统 | API 19、20、21、23、26、28、30、33、35、36；每应用另覆盖自身 minSdk 边界，设备结果按实际证据记录 |
| 设备与 ABI | arm64-v8a、应用实际交付的 armeabi-v7a；x86_64 模拟器；4 KB / 16 KB |
| OEM | vivo、OPPO、小米、华为各选实际使用的代表机型，记录系统 fingerprint |
| 安装与升级 | 首装、正式版本覆盖升级、数据迁移、进程重建、不同 ABI APK、合法密钥轮换 |
| 异常样本 | 重签名、SO/资源改写、清单缺失/损坏、检查超时、错误密码、磁盘不足、设备断开 |

每个矩阵项保存精确配置、用例、设备与 APK 哈希。界面以 `PASS / FAIL / PENDING / NOT_APPLICABLE` 展示，适用性由工程画像和验证计划确定。

### 7.1 加固验收

- 必需保护资产覆盖率 100%，目标明文扫描通过，Native 导出与清单一致。
- 固定源码、工具链、依赖和分析工具，对正式基线、仅 R8、完整加固三组进行配对评估。
- 预选 3～5 个关键方法；记录定位时间、行为恢复程度与分析步骤。M03 基线阶段固定每方法分析预算及成本提升目标，M12 按同一规则复测。
- 正常包及合法升级通过完整性检查，重签名和条目改写样本返回预期原因码。

### 7.2 兼容与性能门槛

- 必测关键路径通过率 100%，新增崩溃、ANR、业务行为差异为 0。
- 同设备、同系统、同数据至少 30 次配对冷启动；p95 增量同时控制在 5% 与 50 ms 内。
- 以最终分发 APK 计，每交付 ABI 包体增量控制在 3 MiB 内。
- 每个 Native 模块完成实际崩溃符号化；Java/Kotlin 测试堆栈通过 mapping 回溯到对应源码。
- 交付结果绑定最终 APK、证书、配置、源码、工具链和验证报告摘要；文件变化后重新验证。

## 8. 研发任务与依赖

全部节点以代码、对应测试和本地证据作为完成条件。

| 编号 | 任务 | 依赖 | 完成产物 / 验收 |
| --- | --- | --- | --- |
| M01 | 初始化三模块工程与版本锁 | 技术方案 | Windows/macOS 启动；运行库 AAR、插件 JAR、基线样例编译；精确工具链锁 |
| M02 | 原 Variant 接入与产物索引 | M01 | Release 源码/资源保持一致；未签名产物、ABI 多 APK、mapping 和索引正确 |
| M03 | R8 规则与逆向基线 | M02 | 反射/JNI/序列化用例通过；建立关键方法、预算和目标清单 |
| M04 | 字符串变换与解密运行库 | M02、M03 | UTF-16/intern/常量内联用例通过；最终 DEX 目标明文扫描通过 |
| M05 | 信息清理与 Native 保护 | M02 | 日志副作用等价；JNI 加载、导出、符号化与 16 KB 用例通过 |
| M06 | 完整性清单与运行库检查 | M02 | 清单生成、逐 APK 派生、签名集合及篡改样本通过 |
| M07 | 本地对齐、签名与最终包索引 | M06 | 双系统签名、升级、lineage、最终哈希及重复 ZIP 条目检查通过 |
| M08 | 队列、取消、恢复与日志 | M02 | 锁、配置快照、事件重放、取消、磁盘不足和中断恢复通过 |
| M09 | 桌面完整操作流程 | M07、M08 | 导入→配置→加固→验证→导出完成，错误定位到阶段和文件 |
| M10 | 设备验证与结果门槛 | M03～M09 | 设备/用例/性能结果绑定最终包，待验证产物可补做验证 |
| M11 | Windows/macOS 安装包 | M09 | 三种架构包在对应系统完成安装、签名/公证、升级与卸载验收 |
| M12 | 综合加固与兼容验收 | M04～M11 | 逆向对比、系统/设备/ABI 矩阵、性能预算、诊断回溯全部通过 |

开发先完成 M01→M02→M03，建立可构建、可安装、可比较的基线，再依赖明确的接口实现各保护模块。

## 9. 研发启动输入

| 输入 | 生成方式 |
| --- | --- |
| 三个样例工程 | M01 建立 Java、Kotlin 多模块、Native 综合样例 |
| 首个真实工程 | 客户端导入源码、指定模块/Variant，生成接入画像与基线 |
| 签名材料 | 本地选择密钥库、别名、历史正式 APK及适用的 lineage |
| 测试设备 | ADB 枚举并选择，保存系统、ABI、页大小和机型清单 |
| 桌面发布身份 | Windows 代码签名证书、macOS Developer ID 与公证凭据在本地打包环境配置 |
| 兼容与逆向清单 | 从样例和真实工程生成规则、核心路径、关键方法与验证预算 |

### 2026-11-10 自动完整性执行补充

最终合并Manifest按声明进程生成独立启动Provider与非导出authority，检查在线程中执行，启动最多等待2100ms且仅CLEAN放行。失败、异常、取消及超时拒绝启动。保留原Application继承关系；attachBaseContext及更早静态初始化在门禁之前。isolatedProcess/useAppZygote服务明确拒绝保护构建。Android13设备已验证正常启动、同证书修改保护asset阻断及换签名阻断；性能目标、API19/20与多进程设备覆盖仍待验。
