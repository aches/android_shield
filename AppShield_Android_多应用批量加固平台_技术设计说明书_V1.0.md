# AppShield Android 多应用批量加固平台

技术设计说明书

版本 V1.0　｜　基准日期 2026 年 11 月 7 日　｜　文档编号 AS TDD 001

适用对象：架构、Android、Native、平台后端、安全测试、质量保障、运维及发布团队。

本文定义 AppShield 的需求范围、系统边界、模块职责、协议与数据模型、发布门禁及研发任务。实施主线是源码工程接入、标准 Android 构建链路、选择性代码保护、服务端可信授权和可重复的逆向评估。生产发布必须同时满足兼容性、安全性、签名和可追溯性要求。

本文中的 MUST 表示强制约束，SHOULD 表示默认采用且偏离时需记录理由，MAY 表示可选能力。接口与数据结构为目标实现契约；容量、性能和风险阈值为初始设计目标，需由试点验证后形成各应用的不可变验收配置，不代表已实现或已通过测试。

## 阅读导航

01 设计总则与范围　02 需求与验收追踪　03 威胁模型与安全分层　04 总体架构与技术选型　05 应用接入与策略治理　06 Gradle 插件与 R8　07 Security SDK 与 Native　08 兼容性与策略降级　09 签名与可信发布　10 批量 CI 与构建隔离　11 制品与供应链　12 设备密钥与服务端授权　13 服务端 API　14 数据模型与一致性　15 REA 与 JADX 验收　16 差异化与防批量破解　17 运行监控与版本恢复　18 Prompt Injection 实验　19 部署与容量　20 里程碑与研发任务　21 交付与上线清单　22 风险与决策记录　23 术语与参考资料。

# 01 设计总则与范围

## 设计目标

AppShield 面向拥有源码和合法发布权限的多应用 Android 团队，为 Java、Kotlin 和 C/C++ 工程提供统一安全构建、运行时风险信号、设备密钥绑定、可信签名、渠道发布及自动逆向评估。主要渠道为 vivo、OPPO、小米和华为；各渠道的上传格式、鉴权和审核规则由独立适配器维护。

平台提高关键逻辑的定位、恢复和跨应用复用成本，并以服务端权限校验限制客户端被篡改后的影响。APK 可被提取和分析，客户端检测与 Native 代码均不能作为不可绕过的信任根。是否达到目标，以约定攻击模型下的测试证据判断。

兼容性优先体现在缩小高级变换范围、保留标准构建链路、独立控制可选检测器；最低安全门槛体现在签名身份、敏感操作授权、防重放与租户隔离不可被兼容降级关闭。两者不能同时满足时，构建或发布结果为 BLOCKED。

## 交付范围

| 范围 | 本期要求 | 实施边界 |
| --- | --- | --- |
| 源码工程 | 多仓库、多 Module、多 Flavor、多 Variant | 以明确支持的工具链组合接入 |
| 构建保护 | Gradle 接入、R8、白名单 ASM、选择性字符串保护 | 默认不变换第三方 SDK 与 AndroidX |
| 客户端安全 | 显式初始化、完整性信号、调试与 Hook 风险、Keystore | 不以单一信号拒绝正常用户 |
| Native | C++17 检测模块、符号治理、ABI 与页大小适配 | 不依赖私有 ART 内存结构 |
| 信任与发布 | 密钥托管、隔离签名、审批、分渠道状态 | 上传成功不等于审核通过或已上线 |
| 兼容保障 | 工程画像、知识库、真机回归、受限降级 | 未验证组合不得自动扩大到全量 |
| 设备与风控 | 密钥注册、证明验证、防重放、请求绑定、风险授权 | 国内设备不强依赖 Google 服务 |
| 评估与运维 | REA 与 JADX、差异化、监控、熔断、恢复 | 逆向评估仅限自有或授权样本 |
| 实验研究 | Prompt Injection 与非执行性文本标记对照实验 | 独立实验包、默认关闭、不得进入生产 |

全量 DEX 加密壳、修改 ART 内部实现、默认运行时下载业务代码、任意 APK 无源码改造及对未授权第三方软件实施攻击均不在本期范围。方法级虚拟化与复杂控制流变换保留扩展点，仅在高价值模块专项验证后启用。

## 优先级与生产门槛

P0 是生产 MVP 必需项；P1 为增强能力，但生产扩量前必须完成与事故控制相关的最小监控、可选模块关闭和恢复演练；P2 为研究能力。需求优先级不改变发布门禁：每个候选版本都必须执行适用的安全测试，不因完整 REA 平台尚未上线而免除基础检查。高价值应用在 REA 自动化验收能力就绪前不得启用高强度生产策略。

## 初始非功能目标

| 项目 | 初始设计目标 | 测量口径 |
| --- | --- | --- |
| 规模 | 300 个应用登记、20 个构建并发 | 容量规划场景，非现有规模 |
| 控制 API | 月可用性 99.9%，查询 p95 小于 500 ms | 排除异步构建和外部渠道耗时 |
| 授权服务 | 月可用性 99.95%，p95 小于 150 ms | 服务端入口至返回，不含公网 RTT |
| SDK 初始化 | 主线程新增耗时 p95 不超过 10 ms | 同设备同版本进行配对测量 |
| 冷启动 | p95 增量不超过 5% 且不超过 50 ms | 两项同时满足；每设备至少 30 轮 |
| 稳态内存 | PSS 增量 p95 不超过 10 MiB | 固定业务脚本与前后台状态 |
| 包体积 | 每交付 ABI 的增量不超过 3 MiB | 以最终分发 APK 为单位 |
| 构建开销 | 全量构建时长 p95 增量不超过 20% | 排除排队，固定缓存条件 |
| 安全硬门槛 | 长期服务端秘密为 0，未授权敏感操作成功为 0 | 在指定扫描和攻击测试集合内 |

应用已有更严格预算时采用更严格值。未达标必须给出缩小保护范围、修复或阻断结果；修改目标须版本化并重新审批，不能把失败测量直接改写为通过。

# 02 需求与验收追踪

需求编号贯穿任务、测试用例、报告和发布审批。所有 P0 需求必须有负责人、实现证据和验收记录；下表中的章节和测试编号构成最小追踪关系。

| 需求 | 内容 | 优先级 | 主要验收证据 |
| --- | --- | --- | --- |
| AS-B01 | 多应用源码接入与画像 | P0 | 第 05 章，三个异构样例接入 |
| AS-B02 | AGP 适配与幂等插桩 | P0 | 第 06 章，缓存与字节码验证 |
| AS-B03 | R8 规则与映射治理 | P0 | keep 审计、反混淆回溯 |
| AS-S01 | Security SDK 与检测契约 | P0 | 第 07 章，超时与初始化测试 |
| AS-S02 | Native 安全和 ABI 管理 | P0 | 16 KB、JNI、崩溃压力报告 |
| AS-S03 | 签名与组件完整性信号 | P0 | 重签名、篡改与服务端授权测试 |
| AS-K01 | 签名身份和最小权限 | P0 | 第 09 章，越权与轮换演练 |
| AS-K02 | 可追踪签名和可信发布 | P0 | 哈希绑定、升级与审批报告 |
| AS-C01 | 兼容画像与知识库 | P0 | 第 08 章，规则命中可解释 |
| AS-C02 | 受限策略选择与降级 | P0 | 降级链测试、安全下限阻断 |
| AS-C03 | 真机回归与双门禁 | P0 | CT 系列用例及性能报告 |
| AS-J01 | 批量 CI 与构建隔离 | P0 | 第 10 章，取消重试和跨租户测试 |
| AS-J02 | 制品版本与来源记录 | P0 | 第 11 章，追溯与重建演练 |
| AS-A01 | 设备密钥和证明验证 | P0 | 第 12 章，信任分级及撤销 |
| AS-A02 | 防重放与业务授权 | P0 | 并发重放、串改与越权均拒绝 |
| AS-R01 | JADX 静态逆向基准 | P1 | 第 15 章，配对基线报告 |
| AS-R02 | REA 自动逆向工作流 | P1 | 固定工具与预算、重复实验 |
| AS-R03 | 恢复率与成本量化 | P1 | TRR、TAM、删失和置信区间 |
| AS-D01 | 受控模块差异化 | P1 | 第 16 章，可复现构建清单 |
| AS-D02 | 跨应用攻击迁移评估 | P1 | RE-08 在 A B C 应用的证据 |
| AS-O01 | 监控与可选检测熔断 | P1 | 第 17 章；MVP 含最小子集 |
| AS-O02 | 策略恢复与修复包 | P1 | 高版本策略回切、提版修复演练 |
| AS-P01 | 注入干扰隔离实验 | P2 | 第 18 章，实验包隔离及对照 |

## 角色与权限

应用负责人维护画像、业务关键路径和保护资产；Android 与 Native 团队维护插件和 SDK；平台团队管理任务与制品；安全团队定义资产、风险门槛与逆向基准；QA 负责功能兼容；发布负责人审批渠道提交；运维负责恢复与证据保全。

平台采用租户和应用两级授权，至少提供应用维护者、策略维护者、构建操作者、安全评审者、签名操作者、发布审批者、审计只读角色。生产策略审批和发布审批实行职责分离；构建发起者不能单独完成生产签名授权及发布批准。紧急角色按工单限时授予，全部写入审计。

# 03 威胁模型与安全分层

## 资产和攻击者能力

保护对象包括服务端授权规则、用户会话、设备私钥、应用签名私钥、构建来源、受限业务算法、运行策略及安全报告。攻击者可获得最终 APK、提取 DEX 与 SO、在自有设备运行调试或 Hook、重签名安装、模拟请求、研究某一应用并尝试迁移到其他应用。另需考虑恶意仓库代码、依赖污染和被入侵 Worker。

测试默认攻击者无法取得正式签名私钥、服务端数据库与生产风控策略；若这些边界被突破，应转为供应链或密钥泄漏事件处理，不能以客户端加固补救。

| 威胁 | 主要控制 | 验证重点 |
| --- | --- | --- |
| 静态还原核心逻辑 | R8、选择性保护、关键逻辑服务端化 | 实际功能恢复与秘密提取 |
| Hook 或调试修改返回值 | 多信号、请求绑定、服务端权限 | 修改本地状态后不能越权 |
| 重签名与二次打包 | 签名集合、可信来源、服务端风险 | 覆盖升级、重打包授权限制 |
| 重放或跨用户转用 | 一次性挑战、会话与 Body 绑定 | 并发重复、替换路径或账户 |
| 一次分析批量复用 | 应用独立配置与等价实现组合 | 跨应用迁移成功率 |
| 构建或依赖被污染 | 隔离、依赖锁、来源记录、签名授权 | Worker 无法直接签任意输入 |
| 设备证明材料伪造 | 服务端验链、信任根和撤销检查 | 自签链、过期挑战、字段不匹配 |
| 文本误导 AI 评估 | 不可信数据隔离、工具最小权限 | 评估器不受样本文本控制 |

## 代码分层

L1 为 UI、普通存储和非敏感流程，采用标准 R8。L2 为业务标识处理、归因及重要流程，采用包或注解白名单保护、选择性字符串处理和受限 Native 化。L3 为授权、设备凭证绑定和高价值规则，客户端只保留必要实现，最终权限和秘密留在服务端；专项高级变换必须有独立兼容与性能报告。

每个应用维护 Protection Asset Manifest，记录 assetId、源码范围、业务价值、等级、允许变换、禁止变换、独立测试向量、服务端依赖和责任人。算法的公开标识、路由地址和证书公钥不属于长期秘密；不得通过掩盖这些字段替代真正的访问控制。

客户端签名校验、SO 哈希和反 Hook 均属于纵深防御。攻击者控制进程后可能伪造检测结果，服务端 MUST 将客户端信号与用户权限、密钥信任、行为和请求验证共同使用。[S7]

# 04 总体架构与技术选型

## 平面划分

控制平面管理应用、策略、任务、审批与审计；构建平面执行源码与工具链；测试平面执行兼容、性能和逆向评估；签名发布平面控制私钥操作和渠道身份；在线安全平面提供设备注册、授权、运行策略和遥测。各平面之间使用短期服务身份和按任务收窄的授权。

```text
应用团队与 CI
     │
Web Console 与 API 网关
     │
应用目录 ─ 策略快照 ─ 构建编排 ─ 发布审批
     │                │               │
隔离 Build Worker → 不可变制品 → 隔离签名服务
     │                │               │
兼容与性能测试   REA 与 JADX 沙箱    最终包回归
     └────────── 门禁证据 ────────────┘
                      │
                渠道适配器与上线观测

线上 App → 设备与证明服务 → 风险授权服务 → 业务服务
       └→ 签名运行策略与遥测接入

MySQL 元数据与审计  Redis 短期状态  对象存储与 Maven 私服
```

构建平面不持有生产签名密钥，逆向沙箱不连接生产网络；线上授权链路不依赖构建调度器的即时可用性。业务服务通过服务身份或本地验签验证授权票据，再自行执行资源和账户权限检查。

## 技术选型基线

| 层级 | 目标技术 | 选型约束 |
| --- | --- | --- |
| 管理界面 | Vue 3 与 TypeScript | 应用、任务、报告、审批统一入口 |
| 控制平面 | Go 模块化服务 | 先按模块组织，不强制全微服务 |
| 构建插件 | Kotlin 与 Android Components API | AGP 适配器隔离版本差异 |
| 编译保护 | R8 与 ASM | R8 前完成合法变换，禁止事后任意改 DEX |
| 客户端 | Kotlin Java 与 C++17 NDK | 单一公开 API，减少 JNI 面 |
| 在线风险 | Spring Boot 3 与 Java 17 | 与既有 Java 业务融合，单独伸缩 |
| 持久层 | MySQL 8 与 Redis | 生产固定到受支持的补丁版 |
| 队列 | Redis Streams | MVP 使用；可靠审计留在数据库 |
| 存储 | MinIO 或 OSS 与 Maven 私服 | 版本化、加密、访问审计 |
| 执行环境 | GitLab CI 或 Jenkins 与临时 Worker | 复用既有 CI，平台管理幂等与配额 |
| 测试设施 | ADB、UIAutomator、Macrobenchmark | 真机与模拟器结合 |
| 密钥 | KMS 或 HSM 与独立签名服务 | 验证具体 provider 与 APK 签名能力 |

版本号在工程引导阶段锁定，文档中的技术大版本不代表所有子版本互相兼容。Gradle、AGP、JDK、Kotlin、NDK、Build Tools、R8 组合 MUST 经矩阵验证后发布；AGP 9 适配不能由 AGP 8 通过结果推断。

## 仓库与模块边界

仓库按 platform、gradle、android、backend、infrastructure、testing 和 docs 组织。gradle 包含 plugin-core、adapter-agp8、adapter-agp9、asm-transform、rules-generator 和 verifier；android 包含 shield-api、shield-runtime、shield-integrity、shield-native、shield-keystore 和 shield-network；testing 包含 compatibility、reverse-benchmark、prompt-injection-lab 和 performance。

模块拆分须隔离稳定职责或易错约束。禁止将空值兜底、字段转发和简单 getter 等一两行逻辑无意义包装成私有方法；插件和 SDK 均应优先保留清晰的执行上下文。仅在复用、稳定领域语义或隔离复杂约束时新增抽象。

# 05 应用接入与策略治理

## 接入流程

接入者提交仓库、包名、构建模块、Variant、业务关键路径、现有签名证书摘要和渠道身份。平台以只读仓库凭据扫描工程，生成画像并记录扫描器版本、证据位置和未知项；随后运行原始基线构建、安装升级和功能回归，再选择保护策略生成候选包。首次接入必须对比基线与候选行为，不能把原工程固有故障计入加固回退。

```json
{
  "appId": "app-10001",
  "packageName": "com.example.demo",
  "module": ":app",
  "variant": "prodRelease",
  "agpVersion": "locked-by-toolchain-profile",
  "minSdk": 26,
  "targetSdk": 36,
  "abis": ["arm64-v8a"],
  "features": {
    "reflection": "PRESENT",
    "dynamicLoading": "NOT_FOUND",
    "multipleProcesses": "PRESENT"
  },
  "sdkTags": ["oaid", "advertising", "push"],
  "evidenceDigest": "sha256:..."
}
```

minSdk 26 与 targetSdk 36 仅为样例。画像使用 PRESENT、ABSENT_CONFIRMED、NOT_FOUND、UNKNOWN 四态；NOT_FOUND 表示扫描未发现，不能当成已经证明不存在。目标系统版本与渠道要求由发布时的版本化规则决定。

## 策略对象

策略由 policyId 与递增 version 标识，内容哈希固定；一旦用于构建不能原地修改。应用默认策略只作为选择入口，任务创建时解析为具体快照。构建策略、运行策略和实验策略分域：构建策略决定二进制变换；运行策略仅调整已内置的受控行为；实验策略不能被生产配置引用。

```yaml
policyId: standard
version: 12
schemaVersion: 1
riskTier: standard
modules:
  r8: {enabled: true}
  asm: {enabled: true, scope: PROJECT, allowlist: own-code-v2}
  integrity: {implementation: integrity-v2}
  runtime: {implementation: runtime-v3, mode: OBSERVE}
  native: {implementation: native-arm64-v2}
  semanticProtection: {enabled: true, assetManifest: assets-v4}
compatibility:
  requiredProfile: android-mainland-v1
  unknownCombination: BLOCK
fallback:
  allowedEdges: [runtime-v3-to-v2, disable-optional-asm]
securityFloor: floor-standard-v3
experiments:
  promptInjection: false
```

策略编译器验证 schema、版本依赖、互斥模块、最低能力、ABI 覆盖和降级图无环。策略状态为 DRAFT、VALIDATED、APPROVED、RETIRED；已批准策略可以停用新构建，但其历史快照和报告不能删除。

运行策略以更高版本号重新发布旧的安全内容完成回切。降级版本号、忽略过期或将未知字段解释为放宽权限均禁止。策略签名和防回滚详见第 12 章。

# 06 Gradle 插件与 R8

## 生命周期和任务契约

插件使用 Android Components 的 finalizeDsl、beforeVariants 和 onVariants 等公开扩展机制，按适配器能力注册 Instrumentation、Artifacts 与 Sources 操作。旧 Transform API 已在 AGP 8.0 移除；不得通过私有任务名称、反射修改 AGP 内部结构或使用 afterEvaluate 拼接不稳定执行顺序。[S1]

配置阶段不拉取网络策略、不读生产秘密；任务执行前解析的策略文件作为输入。每 Variant 生成 profile、有效规则、只读配置、变换清单及报告；通过 Provider API、惰性 Task 注册和显式输入输出支持配置缓存、增量与远程缓存。缓存键包含源码、依赖锁、策略哈希、工具链、变换器版本和差异化参数；秘密与签名产物不进入共享构建缓存。

| 阶段 | 主要输入 | 主要输出 |
| --- | --- | --- |
| 工程检查 | 工程配置、依赖、工具链描述 | 画像、支持性结论 |
| 策略解析 | 不可变策略、资产清单、兼容规则快照 | 有效策略与理由 |
| 构建前生成 | 有效策略、应用身份、公钥集合 | 生成源码与资源、保留规则 |
| 类变换 | 自有类字节码、白名单、变换器版本 | 变换字节码、覆盖清单 |
| 标准优化打包 | R8 与 AGP 标准输入 | APK 或 AAB、mapping |
| 产物验证 | 包结构、规则、Native、配置 | 机器可读报告与摘要 |

任务失败输出阶段、assetId、变换器与诊断码；默认失败关闭发布路径。插件不能因保护错误返回成功或静默跳过必需的 L3 资产。

## 自有 DSL 契约

以下 DSL 是 AppShield 的待实现公开契约。platformAppId 避免与 Android 的 applicationId 混淆；版本必须从工具链与制品目录解析，示例不承诺已有可用插件。

```kotlin
plugins {
    id("com.android.application")
    id("com.appshield.android") version "1.0.0"
}

appShield {
    platformAppId.set("app-10001")
    policySnapshotFile.set(
        layout.projectDirectory.file("shield/policy.json")
    )
    buildProtection {
        r8Enabled.set(true)
        bytecodeInstrumentation.set(true)
        instrumentationScope.set("PROJECT")
        protectThirdPartySdk.set(false)
    }
    compatibility {
        autoFallback.set(true)
        failOnUnknownCompatibility.set(true)
    }
    experiments {
        promptInjection.set(false)
    }
}
```

自动接入采用受控补丁或团队合并的接入变更；不直接批量改写线上分支。对已经启用 R8 的工程合并并审计规则，不重复配置优化链路。Debug 默认关闭高级变换，提供与 Release 相同保护的专用测试 Variant。

## R8 规则治理

规则按平台通用、第三方 SDK 和应用业务三层合并，记录来源、版本、匹配范围与理由。R8 负责移除无用代码、优化与符号重命名；它不能代替运行时授权或防止全部语义恢复。[S2]

反射入口、序列化模型、JNI 名称绑定、WebView 桥、Manifest 组件、Kotlin 元数据和第三方回调分别验证。SDK 通过 consumer rules 提供最小必需保留；禁止用全包 -keep 作为通用修复。每次规则变化输出保留类数、保留方法数、命中范围和相对基线增量，超过应用规则预算则人工评审或阻断。

```proguard
# 样例仅表达按需保留 JNI 入口名称的意图
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}
```

该通用样例不能直接覆盖所有 JNI 绑定模式；最终规则由实际 JNI 接口、动态注册方式及 R8 回归确定。反射字符串保护需显式排除稳定名称和协议字段。mapping.txt 与最终 DEX、源码提交、策略摘要强绑定，用于线上堆栈还原；缺失或错配 mapping 阻止发布。

Baseline Profile、Startup Profile 和资源优化继续沿标准 AGP 与 R8 链路处理。不得在 R8 之后任意修改 DEX 破坏映射、Profile 和签名。离线字节码工具只能作为可验证的构建阶段接入。

## 变换器安全与兼容

ASM 只处理自有代码中注解或白名单资产；默认排除系统、AndroidX、未知第三方 SDK、反射与序列化敏感代码。每次变换写入标记和资产清单，重复运行不得重复注入。对异常表、协程状态机、lambda、接口默认方法、desugaring、多 DEX 与类加载进行测试，栈帧由公开 API 按需要计算。

先验证字节码结构，再通过 R8 编译与设备运行验证。成功插桩并不代表业务等价。高级变换必须具备关闭开关、确定性输入和独立兼容记录；不能生成大规模无用控制流使工具异常来替代安全效果。

插件验收包括：同输入两次构建变换清单一致；不同应用或策略不共享错误缓存；清理后全量与增量结果语义一致；配置缓存可复用；ASM 重复执行幂等；受保护关键资产遗漏时失败；反混淆能定位到正确源码。

# 07 Security SDK 与 Native

## 初始化与公开接口

默认由 Application 显式初始化，不强制增加自动启动 Provider，不无条件改写 Application。初始化只安装调度器、读取本地可信配置并识别当前进程；证书、证明申请、进程扫描和网络交互在后台按预算执行。多进程分别识别 main、business、isolated 等角色，不在每个进程重复启动全量检测和遥测。

```kotlin
AppShield.initialize(
    application = this,
    config = AppShieldConfig(
        appId = "app-10001",
        environment = "production"
    )
)

interface SecurityDetector {
    val id: String
    suspend fun inspect(context: InspectionContext): DetectionResult
}

data class DetectionResult(
    val detectorId: String,
    val status: DetectionStatus,
    val confidence: Int,
    val elapsedMs: Long,
    val evidenceCodes: List<String>
)

enum class DetectionStatus {
    CLEAN, SUSPICIOUS, FAILED, UNSUPPORTED, TIMEOUT
}
```

上述公开接口为目标契约。CLEAN 仅表示本次检测未发现指定信号；FAILED、UNSUPPORTED 和 TIMEOUT 不得自动映射为发现攻击。confidence 为检测器校准值，不是跨检测器通用的攻击概率。SDK 向业务返回状态与 reasonCode，避免业务依赖内部文件路径、进程名和实现细节。

## 检测调度与故障隔离

检测器由业务事件触发，例如冷启动后、登录成功、进入高价值操作前和前后台切换；采用单次合并、频率上限、缓存 TTL 与退避。初始后台单检测预算 100 ms，整批预算 300 ms；超时返回 TIMEOUT 并取消可取消工作，不能假设协程取消可以安全终止正在执行的 Native 函数。

Java 层对可恢复错误做边界捕获并记录，不吞掉致命 VM 错误。Native 的 SIGSEGV 等进程崩溃不能依靠普通异常处理可靠恢复，必须通过内存安全、输入校验和减少危险扫描预防。高风险诊断可以专项使用独立进程，但需评估 IPC、启动与生命周期成本，默认不启用。

客户端只提供信号与本地体验提示；OBSERVE、CHALLENGE、RESTRICT、DENY 由服务端按业务策略决定。单一 Hook、模拟器、root 或调试信号不能直接封禁用户账户。对隐私授权前不可采集的信号，返回 NOT_COLLECTED 对应的证据码并遵循业务同意状态，不通过安全 SDK 绕过同意流程。

## Native 模块与实现要求

首版使用单一 libappshield.so，内部按 core、integrity、runtime、crypto 职责划分。未来只有明确隔离或差异化需求时才拆为多个 SO，避免增加加载和 ABI 管理成本。密码学优先使用平台或经审计的成熟库，不自研算法；长期私钥不置于 SO 或可解密资源。

| 能力 | 实现要求 | 禁止或限制 |
| --- | --- | --- |
| JNI 边界 | 参数长度、空值、数组范围、线程与引用生命周期验证 | 跨 JNI 传播未处理 C++ 异常 |
| 符号治理 | 隐藏内部符号、仅导出必要入口、保存独立符号包 | 删除诊断所需全部构建信息 |
| 完整性 | 检查受控文件或代码片段，记录算法与版本 | 以客户端自校验作为最终授权 |
| 运行环境 | 多证据、受限频率、明确失败状态 | 扫描不可访问内存或依赖 ART 固定偏移 |
| 内存与构建 | 测试构建启用适用 sanitizer、模糊测试 JNI | 生产运行依赖未公开系统接口 |
| 页大小 | ELF 段与打包对齐、实际 16 KB 环境运行 | 硬编码 4096 作为内存页大小 |
| 可观测性 | buildId、模块版本、符号可追溯 | 输出用户秘密或完整请求内容 |

arm64-v8a 为首个必测交付 ABI；armeabi-v7a 只在应用需要时保留，x86_64 可用于适用测试环境。每个应用以自身 ABI 清单检查覆盖，不能因为 AppShield 自身 SO 通过而忽略第三方预编译 SO。16 KB 兼容必须同时验证 ELF、APK ZIP 对齐与实际运行；仅调整打包不能修复 ELF 内部假设。[S3]

# 08 兼容性与策略降级

## 支持矩阵与知识库

兼容矩阵由 toolchainProfile、deviceProfile、sdkProfile 和 policyProfile 构成。维度包括 AGP、Gradle、JDK、Kotlin、R8、NDK、minSdk、targetSdk、系统 API、OEM、ROM、SoC、ABI、页大小、第三方 SDK、SDK 与变换器版本。记录精确版本与设备 build fingerprint 摘要，不能用单一 OEM 名称代表全部机型。

首批认证矩阵覆盖应用 minSdk 对应系统、主要活跃系统、当前最高目标系统及其前一主要版本；覆盖 vivo、OPPO、小米、华为的代表性低中高档设备与至少一个标准 Android 环境。覆盖 4 KB 与 16 KB 页大小、无 Google 服务环境、多进程和应用使用的各 ABI。具体机型清单在试点冻结，后续依据设备分布和事故补充，不宣称全 Android 设备兼容。

知识规则包含 ruleId、version、selector、severity、action、replacement、evidenceId、owner、validFrom、expiresAt 和 confidence。规则既可标记不兼容，也可指定已验证回退；命中时必须输出匹配字段和证据。冲突时强制安全约束优先，其次阻断规则、版本更精确规则；仍冲突则人工处理，不任意选择。

## 策略候选与降级算法

先解析不可变应用画像和规则快照，生成已批准的候选集合；排除已知冲突，验证最低安全能力，再构建和测试。失败只能沿策略中允许的有向无环降级边移动，默认最多 3 次候选尝试。每个候选产生独立 attempt、有效策略哈希与完整报告；降级改变二进制时必须重建，改变运行配置时也必须验证最终配置对应的全部门禁。

不能把测试失败、基础设施异常与安全攻击混为一类。设备离线、工具崩溃和网络故障先记 INFRA_ERROR；只按既定重试预算重跑，不能触发安全能力降级。没有证据的未知兼容组合默认 BLOCK，允许进入隔离验证队列，不进入生产渠道。

| 问题 | 允许处理 | 必须保持 |
| --- | --- | --- |
| 自有类插桩导致启动失败 | 关闭指定可选变换器或缩小白名单 | R8、强制授权和关键资产最低保护 |
| 特定 ROM 检测误报 | 降低可选检测权重或换已验证实现 | 服务端用户与资源权限 |
| Native 模块崩溃 | 使用已验证旧实现或 Java 替代候选 | 重新构建与完整回归 |
| 反射字符串被修改 | 按资产排除特定变换 | 其他保护和 keep 审计 |
| 第三方 SO 不支持 16 KB | 升级依赖、重编译或阻断对应发布 | 不以关闭检测器掩盖安装故障 |
| 证明不可验证 | 降低设备信任等级并增强验证 | 不伪造硬件可信结果 |
| 身份、签名或请求验签失败 | 拒绝敏感操作或阻止发布 | 不允许兼容豁免 |

## 兼容性验收用例

| 用例 | 场景与覆盖 | 通过条件 |
| --- | --- | --- |
| CT-01 | 首装、冷启动、热启动、清数据 | 所有必测设备完成关键路径，无新增崩溃 |
| CT-02 | 线上包覆盖升级、数据库迁移 | 签名连续、数据和登录态按业务预期保持 |
| CT-03 | 登录、支付、授权、账户退出 | 业务结果与基线一致，不发生越权 |
| CT-04 | 广告、OAID、归因、推送 | 同意状态、回调、后台及渠道行为符合预期 |
| CT-05 | 反射、序列化、JNI、协程 | 编解码和调用向量全通过 |
| CT-06 | 多进程、WebView、进程重建 | 不重复注册、不阻塞启动、状态恢复正确 |
| CT-07 | 弱网、离线、时钟漂移、授权超时 | 普通功能按业务降级，敏感操作不失去授权 |
| CT-08 | ABI、4 KB 与 16 KB、SO 加载 | 全部交付 SO 验证及实际安装运行通过 |
| CT-09 | 长稳、前后台、休眠、权限变化 | 无新增崩溃与 ANR，调度频率受限 |
| CT-10 | 各渠道最终分发包与升级 | 最终签名身份、关键功能及升级链通过 |
| CT-11 | 策略过期、签名失败、回切、断网 | 可信缓存与内置基线工作，防回滚有效 |
| CT-12 | 插件与 SDK 更新和候选降级 | 报告可追溯，安全下限不能被降级 |

必测关键路径通过率为 100%，阻断级未解决缺陷为 0；失败用例不得通过删除设备或改变分母隐藏。功能比较允许预先批准的观测字段差异，不允许授权、同意状态或关键业务结果变化。

性能采用同设备、同系统、同数据集的基线与候选配对测量，清楚区分冷启动和缓存条件。每设备至少 30 次有效冷启动，报告中位数、p95 与分布；监测工具开销一致。灰度额外观测 crash-free session 下降不超过 0.1 个百分点、ANR 会话率上升不超过 0.05 个百分点作为初始报警线，不能用小样本波动直接作安全结论。

# 09 签名与可信发布

## 身份与密钥管理

SigningIdentity 绑定租户、应用、包名、证书 SHA-256、证书历史、密钥 provider 引用、允许渠道、环境、算法及轮换策略。数据库只保存 keyReference 与公开证书，不保存明文私钥。渠道的上传密钥、最终应用签名密钥和平台证据签名密钥分开建模；不能假设它们相同。

构建 Worker 无正式签名权限。签名服务只接受受控身份、不可变输入摘要、包名、versionCode、policyHash、审批授权和时效匹配的请求，自行从可信制品仓下载并重算哈希。它同时验证来源记录、门禁和授权范围，不能只相信 Worker 提供的任意文件及通过声明。

HSM 方案需先验证目标算法、Java provider、apksig 集成、吞吐、备份与密钥轮换；不能因使用 HSM 就默认普通 apksigner 命令可直接使用远程密钥。若仅支持受保护导入式密钥库，必须记录密钥出域风险和隔离补偿，不能标称私钥从不离开 HSM。

## APK 与 AAB 流程

APK 流程为：构建未签名候选包，完成结构与对齐校验，静态检查与测试签名副本回归，获得签名授权，隔离签名，执行 apksigner verify，再对已签最终包进行安装、覆盖升级与核心路径回归，形成最终发布门禁和发布审批。zipalign 必须在签名之前，签名之后不得改动包内容。[S4]

AAB 使用其适用的 JAR 签名链路和独立校验，不使用 apksigner 对 AAB 签名。按分发目标使用 bundletool 生成代表性 split APK 集测试；若渠道重签或生成最终包，登记其最终应用证书并取得可用的最终包验证证据。文档不假定国内所有渠道接受 AAB。[S10]

候选报告绑定待签输入与测试签名副本的 hash，签名服务证明输入到最终包的对应关系；最终包报告绑定 finalArtifactHash。发布审批绑定最终包、证书、策略、versionCode 和全部门禁摘要。审批后替换任意输入使审批失效。

## 签名连续性与发布状态

上线前验证历史正式包的签名及升级兼容；密钥轮换须验证目标系统与渠道对签名 lineage 的支持，不能只改证书白名单。versionCode 单调递增并在创建发布申请时预占，避免并行任务重复发布。

发布聚合状态为 DRAFT、GATES_PASSED、APPROVAL_PENDING、APPROVED、SUBMITTING、PARTIAL、REVIEWING、LIVE、REJECTED、CANCELLED。每渠道维护独立状态和外部 receipt；一个渠道失败不能覆盖其他渠道的真实上线状态。审批可在正式提交前撤销；提交后采用撤单、暂停灰度或修复版本，不能承诺所有渠道即时回退。

渠道适配器提供 validatePackage、submit、queryStatus、cancelSubmission 和 rolloutCapability 契约，公开能力表；不支持取消或灰度的渠道显式返回 UNSUPPORTED。网络超时先查询外部状态，禁止盲目重复上传。审核政策快照记录抓取时间、来源、适用渠道和责任人，过期前重新核验。

# 10 批量 CI 与构建隔离

## 编排和任务状态

批量任务展开为 app × variant × channelGroup 的 DAG。共用二进制且渠道不需改包时复用同一构建；渠道需独立资源或签名时建立不同候选。单应用失败不取消其他应用；批次支持暂停新增调度、取消未完成工作和只重试失败项。

```text
RECEIVED → SCANNING → POLICY_RESOLVED → BUILDING
 → CANDIDATE_TESTING → SIGN_AUTH_PENDING → SIGNING
 → FINAL_TESTING → GATES_PASSED

异常终态  FAILED  BLOCKED  CANCELLED
可恢复异常  RETRY_WAIT → 新 attempt
```

签名授权是对候选输入的受限操作授权，正式发布审批在最终包回归之后完成。编排器用数据库状态机与版本号 CAS 更新任务；队列按至少一次投递处理，不能依赖“只投递一次”。Worker 领取短期租约并心跳续期；租约失效后迟到结果凭 fencingToken 被拒绝，避免旧 Worker 覆盖新结果。

重试区分基础设施和确定性代码失败。初始基础设施最多重试 2 次并指数退避；编译错误、策略不满足和门禁失败不自动重复同样输入。cancel 终止进程树和短期凭据，阻止后续签名；已完成的外部提交不能通过本地取消撤销。

## 隔离模型

任意源码和 Gradle 脚本按不可信构建输入处理，采用临时容器或虚拟机，无特权、无宿主 Docker socket、无生产网访问。跨团队或高风险租户使用更强虚拟机边界，不能仅凭容器命名空间宣称消除宿主逃逸风险。工作区和临时卷任务后清理，构建缓存按租户与信任等级分区。

源码凭据只读、短期、限定仓库；依赖出口仅允许受控制品代理。资源设 CPU、内存、磁盘、运行时长和日志上限，避免压缩包炸弹、磁盘耗尽或日志泄露。制品上传凭据限定任务路径和有效期，不允许覆盖已有对象。

普通构建、正式签名、兼容真机和逆向任务分别配额。调度优先级为生产修复、正式候选、接入验证、研究实验，并设置租户公平性和每应用串行发布锁。队列积压时拒绝或延迟研究任务，避免影响线上授权服务。

## CI 接入契约

CI 模板依次解析提交、获取策略快照、调用构建 API、等待终态、读取报告和发起发布申请。分支名只用于展示，平台实际检出不可变完整 commit；子模块、Git LFS 和依赖也需锁定。构建完成后回传 buildId、attemptId、有效策略、工具链、产物摘要和报告索引。

签名和发布不由仓库脚本直接触发 provider 命令。所有回调经签名或服务身份认证、限时并去重；WebHook 重复、丢失或乱序时可通过状态查询恢复。自动化接口不能绕过生产审批策略。

# 11 制品与供应链

## 制品清单

| 制品 | 必需性 | 访问级别 |
| --- | --- | --- |
| APK 或 AAB 与分包清单 | 按交付类型必需 | 应用内授权下载 |
| build-manifest.json | 必需 | 包含全部输入摘要与工具链 |
| effective-policy.json | 必需 | 应用与安全团队 |
| mapping.txt | R8 构建必需 | 敏感，仅诊断与安全授权 |
| native-symbols.zip | 含 Native 时必需 | 敏感，与 buildId 绑定 |
| sbom.json | 必需 | 依赖名称、版本、来源及许可证 |
| 兼容与性能报告 | 必需 | 质量与发布授权 |
| 逆向与安全报告 | 按应用门槛必需 | 敏感，包含可复用攻击发现 |
| 签名与发布证据 | 正式发布必需 | 审计与发布授权 |

对象路径采用 tenant/app/build/attempt/digest，不以可变的 latest 作为正式引用。每个对象记录 SHA-256、大小、MIME、加密密钥引用和保留策略；上传后由可信服务校验。mapping、符号和逆向报告不使用公开链接，短期下载链接需受审计且不能出现在普通构建日志。

## 来源证明与可复现性

Build Manifest 记录源码 commit、依赖锁摘要、Worker 镜像 digest、Gradle Wrapper 校验、JDK 与全部 Android 工具版本、插件与 SDK 摘要、策略和兼容规则版本、资产清单、差异化参数、任务身份及时间。平台证据签名密钥与应用签名密钥分离。

先保证相同输入生成相同变换结果与逻辑制品清单；进一步校验可复现字节时区分未签名包、签名元数据、ZIP 时间戳和外部下载等不确定因素。最终签名包字节不一致不能直接推断逻辑被篡改，但必须解释差异；无法解释的差异阻断发布。

私服与插件发布采用制品校验、访问控制、审批和撤销。漏洞与许可证扫描设置阻断等级，已知高危且可利用依赖不能因为已加固而豁免。发生 SDK 或插件污染时可依据 manifest 查询全部受影响应用、构建和渠道版本。

# 12 设备密钥与服务端授权

## 信任分级

设备密钥优先由 Android Keystore 生成不可导出 EC P-256 密钥，使用 SHA256withECDSA。StrongBox 可用时按策略优先尝试，失败后依策略转 TEE 或软件级，并报告实际等级；不得把 API 调用成功当成硬件证明通过。Keystore 可降低私钥提取风险，但被控制的 App 进程仍可能调用密钥签名。[S5][S11]

信任等级至少分 VERIFIED_STRONGBOX、VERIFIED_TEE、SOFTWARE_OR_UNVERIFIED 和 REVOKED。验证包括受信根、完整证书链签名、有效期、撤销状态、challenge、实际公钥、用途、算法、安全等级以及可获得的 verifiedBoot、设备锁定和应用身份扩展。根集合、证明解析器与撤销源版本化维护；未知根和过期撤销快照不能升级为已验证高信任。

设备证明说明密钥及生成时相关属性，不能独立证明当前客户端运行代码完整，也不能单凭注册时证书为后续所有请求永久背书。国内设备没有可验证证明时按低信任路径处理，结合账户增强验证和服务端额度，不以 Google Play Integrity 为唯一入口。

## 注册与轮换协议

注册先由业务登录态或专用受限 enrollment token 建立用户、应用和租户上下文。服务端返回 32 字节随机 challenge、challengeId、expiresAt 与协议版本，初始 TTL 120 秒；挑战一次性，绑定用户会话、应用、用途和预期 key 参数。客户端生成密钥，将 challenge 用作证明挑战，并提交公钥、证书链和对注册上下文的持钥签名。

服务端验证持钥、挑战与证明后原子消费 challenge，持久化 deviceId、keyId、信任结果、证明摘要和绑定关系。deviceId 是平台随机安装身份，不是 OAID、IMEI 或可跨 App 追踪的硬件标识；卸载或清除数据后按新安装重新注册。

轮换要求有效会话、旧密钥对新公钥和轮换 challenge 的签名，以及新密钥持有证明；旧密钥与新密钥可在初始 24 小时受限窗口并存，之后撤销旧密钥。旧密钥丢失走账户恢复与重新证明，不能仅凭 deviceId 更换公钥。账户退出撤销会话绑定，账户切换重新建立授权关系，避免将设备当成账户权限。

## 敏感请求签名契约

签名使用版本化、长度可验证的 UTF-8 规范串；每个字段用换行分隔，字段值拒绝 CR 与 LF，固定顺序如下。bodyDigest 为原始请求体字节的 SHA-256 小写十六进制；无 Body 时取空字节摘要。签名输出为 ASN.1 DER ECDSA 的 Base64URL 无填充编码；与运行策略 JWS 的签名编码分别实现并测试。

```text
AS-REQ-V1
appId
keyId
challengeId
METHOD
canonicalPathAndQuery
bodyDigest
sessionBindingId
actionType
requestId
timestampSeconds
```

METHOD 使用大写；canonicalPathAndQuery 由客户端和网关共用测试向量定义：路径仅规范化一次，不重复 URL 解码，不允许点段、非法 UTF-8 或含糊的斜杠编码；查询参数按规范编码后排序，敏感接口拒绝重复参数名。不得让网关解析方式与业务服务不同。初期敏感操作可采用固定无查询 POST 路径降低歧义。

服务端签发 action challenge 时已经绑定上述用户、会话、appId、keyId、actionType、资源和预期业务请求摘要。客户端不能通过同时修改 Body 与摘要把挑战转用于其他操作。timestamp 初始允许正负 60 秒偏差，仅辅助限时，防重放依赖一次性挑战与服务端记录。挑战初始 TTL 120 秒。

服务端先认证会话、检查归属与撤销，再校验签名、上下文和请求摘要，最后原子消费挑战。Redis 故障时敏感授权拒绝或要求稍后重试，不采用无防重放的开放模式。挑战消费后写入持久授权记录失败则不返回许可；客户端使用新挑战重试，旧请求通过幂等记录查询结果。

## 风险决策与业务执行

风险输入包含 AppIntegrity、DeviceKeyTrust、RuntimeSignals、UserSession、RequestIntegrity、BehaviorSignals 和 HistoricalRisk。结果为 OBSERVE、CHALLENGE、RESTRICT 或 DENY，另带 riskLevel、policyVersion、reasonCodes、expiresAt 与 decisionId。对外 reasonCodes 只暴露可处理的粗粒度原因，内部审计保留具体依据。

验证成功不直接执行业务。授权服务签发初始有效期 60 秒的一次性授权票据，绑定 aud、用户、应用、keyId、actionType、资源、Body 摘要、requestId 和 jti；业务服务通过内部接口或验签核对票据，再做自身资源权限、余额、额度及状态检查。业务幂等记录与实际操作应位于同一事务边界，确保重复票据或超时重试不会重复扣款或发放权益。

高风险操作在授权服务不可用时不自动放行，可返回稍后重试或转已定义的增强验证流程；普通浏览、离线内容等按业务可用性策略继续。不能把所有网络失败解释为设备攻击，也不能将客户端的 ALLOW 字段作为服务端执行依据。

## 运行策略签名与回切

运行策略采用 JWS ES256，payload 包含 appId、policyVersion、schemaVersion、issuedAt、expiresAt、minSdkVersion、minBuildVersion、适用人群和受限模块参数。客户端内置可信公钥集合，依据 kid 选择，未知 kid 拒绝；普通网络返回的公钥不能自行成为信任根。

公钥轮换通过已信任密钥签名的信任集合或 App 更新交付，保留重叠期和撤销路径。策略版本单调增加；回切旧行为时发布更高版本的新 payload。客户端保留有效的 last-known-good，在签名错误或断网时使用仍有效缓存，过期后采用内置安全基线并由服务端维持敏感操作的最低版本要求。

客户端本地最高版本记录不能抵御已控制设备上的任意快照回滚，因此防回滚同时依赖服务端最低可接受策略和构建版本。运行策略只允许选择包内已有实现，禁止携带可执行代码、任意脚本、动态地址命令或关闭强制身份校验的选项。

# 13 服务端 API

## 通用契约

控制 API 使用 /api/v1，设备安全 API 使用 /api/v1/security，内部服务使用独立网络与工作负载身份。管理端采用 OIDC 和应用级 RBAC；Worker 使用短期工作负载身份；客户端以业务 Access Token 加设备持钥验证。认证后的主体决定 tenantId，不能直接信任请求体中的租户字段。所有按 ID 查询先校验租户与应用范围。

统一 JSON，UTF-8，ID 为不透明字符串，时间为 RFC 3339 UTC，摘要为固定编码的 SHA-256。长任务创建返回 202 和状态地址；分页采用稳定 cursor、默认 50、最大 200。资源变更用 ETag 或 version 做乐观锁。请求体、批次、日志和事件均设大小限制；初始事件批次最多 100 条且不超过 256 KiB。

变更和外部副作用接口接受 Idempotency-Key，按主体、路由和业务范围记录规范化请求摘要。初始在线幂等结果保留至少 24 小时；同键不同内容返回 409，同键相同内容返回原结果。正式签名和渠道发布另有持久唯一业务键，不因 24 小时过期而允许重复副作用。requestId 用于追踪，不能替代授权或幂等键。

## 控制平面接口目录

下表路径相对于 /api/v1。发布接口的权限分别校验，查询能力不能隐含审批权限。

| 方法 | 路径 | 契约与结果 |
| --- | --- | --- |
| POST | /apps | 创建应用与仓库绑定，201 |
| GET | /apps/{appId} | 应用画像、默认策略和渠道配置，200 |
| PATCH | /apps/{appId} | ETag 更新非历史字段，200 |
| POST | /policies | 创建不可变策略版本，201 |
| POST | /policies/{id}/validate | schema 和兼容验证，202 |
| POST | /policies/{id}/approve | 独立安全审批，200 |
| GET | /policies/{id} | 具体版本与内容摘要，200 |
| POST | /batches | 展开多应用 DAG，202 |
| GET | /batches/{id} | 批次、构建列表和汇总状态，200 |
| POST | /batches/{id}/pause | 暂停新调度，不中断已执行步骤，202 |
| POST | /batches/{id}/resume | 恢复调度，仍受配额与门禁限制，202 |
| POST | /batches/{id}/cancel | 取消未完成工作，外部提交另行对账，202 |
| POST | /builds | 创建绑定 commit 的构建，202 |
| GET | /builds/{buildId} | 状态、attempt、有效策略与阶段，200 |
| POST | /builds/{buildId}/cancel | 请求取消，202 |
| POST | /builds/{buildId}/retry | 创建新 attempt，不改历史，202 |
| GET | /builds/{buildId}/report | 门禁、证据及受限下载索引，200 |
| GET | /compatibility/rules | 按画像和版本查询规则，200 |
| POST | /compatibility/rules | 创建候选规则并关联证据，201 |
| POST | /compatibility/rules/{id}/approve | 批准具体规则版本和证据，200 |
| POST | /benchmarks | 创建授权样本逆向任务，202 |
| GET | /benchmarks/{id} | 配置、运行状态、指标与证据，200 |
| POST | /releases | 绑定最终制品创建发布申请，201 |
| POST | /releases/{id}/approve | 审批摘要和签名身份，200 |
| POST | /releases/{id}/submit | 幂等提交指定渠道，202 |
| GET | /releases/{id} | 聚合及各渠道真实状态，200 |
| POST | /runtime-policies | 创建签名运行策略候选，201 |
| POST | /runtime-policies/{id}/approve | 审批内容与适用人群，200 |
| POST | /runtime-policies/{id}/publish | 签名并分批分发已批准策略，202 |
| POST | /incidents | 登记事故、受影响范围及处理，201 |

```json
{
  "appId": "app-10001",
  "gitRef": "refs/tags/v1.2.0",
  "gitCommit": "full-immutable-commit-id",
  "variant": "prodRelease",
  "policyId": "standard",
  "policyVersion": 12,
  "channels": ["vivo", "oppo", "xiaomi", "huawei"],
  "runCompatibilityTests": true,
  "runReverseBenchmark": true
}
```

创建构建时，服务端强制应用要求的测试集合；即使客户端传 false，也不能关闭必需门禁。响应示例为 {"buildId":"bld-001","status":"RECEIVED","policyHash":"sha256:...","statusUrl":"/api/v1/builds/bld-001"}。真实 commit 与摘要必须满足格式验证，示例占位值不作为可执行请求。

发布申请包含 appId、buildId、finalArtifactId、finalArtifactSha256、gateSetDigest、signingIdentityId、versionCode 与 channels。approve 绑定这些字段的审批摘要；submit 校验审批仍有效，状态与版本一致，授权未撤销，防止检查后替换。

签名身份由受控管理接口创建、查询和停用，创建只接收 provider 引用与公开证书，不接收可被日志记录的明文私钥。身份停用禁止新签名，不删除历史证据。管理接口按 /signing-identities 资源建模，停用使用 POST /signing-identities/{id}/disable，需独立权限与审计。

## 内部执行接口

内部路径以 /internal/v1 开头，不经公开客户端网关暴露。Worker、签名服务和评估器均以工作负载身份调用，并限定到具体任务。

| 方法 | 路径 | 强制校验 |
| --- | --- | --- |
| POST | /worker-leases | 领取工作，返回租约与 fencingToken |
| POST | /worker-leases/{id}/heartbeat | 校验任务归属、token 与租约有效期 |
| POST | /attempts/{id}/complete | 校验有效租约、报告 schema 与制品摘要 |
| POST | /signing-authorizations | 独立权限批准候选摘要和签名范围 |
| POST | /signing-jobs | 自行重算可信输入、授权、证书与包身份 |
| POST | /test-results | 可信测试身份提交环境和制品绑定证据 |
| POST | /authorization-tokens/consume | 业务身份、受众、摘要、唯一 jti 与权限 |

报告至少包含 schemaVersion、buildId、attemptId、artifactHash、effectivePolicyHash、toolchainDigest、suiteVersion、environmentDigest、startedAt、completedAt、caseCounts、evidenceRefs 和 conclusion。conclusion 为 PASS、FAIL 或 INCONCLUSIVE；门禁服务依据可信原始结果计算结论，不直接接受普通 Worker 的“全部通过”布尔声明。

## 设备安全接口目录

下表路径相对于 /api/v1/security。注册类接口也要求限流与受限身份，不能作为公开无限密钥注册入口。

| 方法 | 路径 | 关键输入与输出 |
| --- | --- | --- |
| POST | /registration/challenge | appId、用途；返回挑战、版本与过期 |
| POST | /devices/register | 公钥、证明链、持钥签名；返回设备与等级 |
| POST | /devices/rotate-key | 轮换 challenge、双重持钥证明 |
| POST | /devices/{id}/revoke-key | 经账户恢复或内部授权撤销，幂等 |
| POST | /actions/challenge | 操作、资源、Body 摘要；返回绑定挑战 |
| POST | /actions/authorize | 完整请求上下文、签名和风险信号 |
| POST | /events/batch | 去重 eventId 与有限信号批次，202 |
| GET | /policies/current | 应用与构建上下文；返回 JWS 或 304 |

```json
{
  "appId": "app-10001",
  "keyId": "key-001",
  "challengeId": "chl-001",
  "requestId": "req-001",
  "actionType": "REDEEM_BENEFIT",
  "method": "POST",
  "canonicalPathAndQuery": "/business/v1/benefits/redeem",
  "bodyDigest": "lowercase-sha256-hex",
  "sessionBindingId": "ses-opaque-id",
  "timestampSeconds": 1794000000,
  "signature": "base64url-der-ecdsa"
}
```

返回 decisionId、decision、riskLevel、policyVersion、reasonCodes、expiresAt；仅在业务策略允许且全部强制校验通过时返回 authorizationToken。票据不是可跨操作复用的登录 token。业务服务的票据消费接口属内部 API，并验证调用服务的 aud 范围。

## 错误与重试语义

错误响应包含 code、message、requestId 和可选 retryAfterSeconds；敏感内部依据不返回客户端。401 为身份失效，403 为权限或风险拒绝，409 为幂等或状态冲突，422 为策略与输入不满足，429 为限流，503 为依赖不可用。

| 错误码 | HTTP | 调用方处理 |
| --- | --- | --- |
| APP_POLICY_UNSUPPORTED | 422 | 更换已批准候选，不原样重试 |
| BYTECODE_TRANSFORM_FAILED | 422 | 查看资产和变换报告 |
| COMPATIBILITY_GATE_FAILED | 422 | 沿允许降级边重建测试 |
| SECURITY_GATE_FAILED | 422 | 修复或提高保护，不绕过门禁 |
| SIGNING_IDENTITY_MISMATCH | 403 | 阻断签名与发布 |
| DEVICE_ATTESTATION_INVALID | 403 | 使用规定恢复或低信任流程 |
| REQUEST_REPLAY_DETECTED | 409 | 查询原结果或申请新挑战 |
| IDEMPOTENCY_CONFLICT | 409 | 不得复用同键提交不同内容 |
| RELEASE_NOT_APPROVED | 403 | 完成有效审批 |
| AUTHORIZATION_UNAVAILABLE | 503 | 普通功能继续，敏感操作稍后重试 |

内部风险细分码映射为有限对外错误，避免暴露检测器特征。服务端对过期挑战、自签链、重复注册和批量事件设置账户、安装身份与 IP 等多维限流，限流数值在压测与误伤评估后冻结。

# 14 数据模型与一致性

## 统一约定

核心 ID 采用 CHAR(26) ASCII 不透明 ID，tenant_id 和 app_id 明确标识范围；外部 ID 不承载权限。时间使用 DATETIME(3) UTC，版本与 versionCode 用 BIGINT，SHA-256 用 BINARY(32)，可变策略使用 JSON 并保留 schema_version。公开 API 对大整数按约定字符串返回，避免 JavaScript 精度问题。

每张可变实体含 created_at、updated_at、version；审计与已批准快照追加写，不通过软删除改变历史事实。涉及租户的关联使用包含 tenant_id 的唯一键与复合外键，或在受控写入路径实现等价验证；任何方案都要执行跨租户负向测试。数据库账号按模块授权。

## 控制平面实体

| 表 | 关键字段 | 唯一键与关系 |
| --- | --- | --- |
| as_app | tenant_id、id、package_name、repo_id、status | tenant_id 与 package_name 唯一 |
| as_app_channel | app_id、channel、external_app_id、cert_set | 应用与渠道唯一，隔离渠道身份 |
| as_app_profile | app_id、version、content、evidence_digest | 应用与画像版本唯一 |
| as_policy | policy_id、version、content_hash、content、status | 租户 策略 版本唯一，不可变 |
| as_build | id、app_id、commit_id、variant、policy_ref、status | 索引应用 状态 创建时间 |
| as_build_attempt | build_id、attempt_no、lease、fencing_token、result | build_id 与 attempt_no 唯一 |
| as_batch | id、initiator、status、counts | 关联多个构建及批次快照 |
| as_artifact | build_id、attempt_id、kind、sha256、object_key | 租户 hash kind 唯一 |
| as_signing_identity | app_id、cert_sha256、key_ref、status | 应用与身份唯一，证书历史独立 |
| as_signing_job | identity_id、input_hash、output_hash、auth_digest | 授权摘要与输入组合防重复 |
| as_release | app_id、artifact_id、version_code、gate_digest、status | 应用 version_code 发布轨道唯一 |
| as_release_approval | release_id、approver、approval_digest、expires_at | 追加写，绑定审批对象摘要 |
| as_channel_release | release_id、channel、receipt、status | 发布与渠道唯一 |
| as_compatibility_rule | rule_id、version、selector、action、evidence | 规则与版本唯一 |
| as_test_run | attempt_id、artifact_hash、suite_version、result | 绑定候选或最终包与测试环境 |
| as_benchmark_run | artifact_hash、profile_hash、budget、result | 固定工具、种子与证据索引 |

一个 App 有多个 profile、build 和 release；一个 build 有多个 attempt，每个 attempt 有独立策略与制品；release 只绑定一个不可变最终制品，多个渠道记录独立演进。签名前与签名后包应为不同 artifact 记录，通过 signing_job 建立对应关系。

## 在线安全实体

| 表 | 关键字段 | 唯一键与关系 |
| --- | --- | --- |
| as_device | app_id、device_id、status、install_metadata | 应用内安装身份，不存全局硬件 ID |
| as_device_binding | device_id、user_ref、session_ref、status | 用户会话绑定历史，与设备分离 |
| as_device_key | key_id、device_id、public_key_spki、trust、status | 应用与 key_id 唯一，保留轮换历史 |
| as_attestation_record | key_id、challenge_id、root_version、result | challenge_id 唯一消费，存证据摘要 |
| as_action_authorization | request_id、challenge_id、jti、subject_ref、body_hash | 应用内 request_id 与 challenge_id 各自唯一 |
| as_risk_event | event_id、app_id、device_ref、signal、created_at | 应用 event_id 去重，按时间归档 |
| as_risk_decision | decision_id、request_id、policy_version、reasons | 持久可审计，不靠 Redis 留证 |
| as_runtime_policy | app_id、version、payload_hash、jws、expires_at | 应用与版本唯一 |
| as_security_incident | scope、severity、owner、status、timeline | 关联受影响构建和策略 |
| as_idempotency | subject_scope、route、key_hash、request_hash、result | 作用域与 key_hash 唯一 |
| as_outbox | aggregate_id、event_type、payload、published_at | 事务内写入，消费者幂等 |
| as_audit_log | actor、action、object、digest、trace_id、created_at | 追加写，异地存档与完整性校验 |

Challenge 原始随机值、短期使用状态和速率窗口在 Redis，持久记录只保存必要摘要、用途与结果。证明原始链或逆向报告如需保留，置加密对象存储并限时访问；不能在数据库日志中输出完整 token 或证明载荷。

## 关键约束示例

```sql
CREATE UNIQUE INDEX uk_app_package
  ON as_app(tenant_id, package_name);
CREATE INDEX idx_build_app_status_time
  ON as_build(tenant_id, app_id, status, created_at);
CREATE UNIQUE INDEX uk_build_attempt
  ON as_build_attempt(tenant_id, build_id, attempt_no);
CREATE UNIQUE INDEX uk_release_version
  ON as_release(tenant_id, app_id, version_code, release_track);
CREATE UNIQUE INDEX uk_channel_release
  ON as_channel_release(tenant_id, release_id, channel);
CREATE UNIQUE INDEX uk_auth_request
  ON as_action_authorization(tenant_id, app_id, request_id);
CREATE UNIQUE INDEX uk_auth_challenge
  ON as_action_authorization(tenant_id, app_id, challenge_id);
CREATE INDEX idx_risk_device_time
  ON as_risk_event(tenant_id, app_id, device_ref, created_at);
```

以上是字段和索引契约，正式迁移还须定义 NOT NULL、长度、外键、状态检查、JSON schema 校验与在线变更策略。全局制品去重不得泄露其他租户是否拥有某 hash；授权和下载始终按租户资源记录检查。

## 事务与保留策略

任务状态变化和 Outbox 事件同事务提交，消费者以事件 ID 去重；对象上传先写暂存、校验后提交元数据，孤儿对象定期清理。外部签名或渠道提交不能纳入数据库事务，使用持久 intent、幂等键、外部 receipt 与对账补偿实现一致性。

初始保留建议：构建日志 30 天，原始遥测 30 天，聚合指标 180 天，证明原始材料 30 天，决策和发布审计 365 天；mapping、符号与正式包覆盖应用支持期并额外保留一个恢复窗口。具体期限由数据负责人依据业务和适用要求审批，不把上述设计值当成统一法定期限。

标识使用应用内随机 ID 或服务端伪名化引用；采集不包含通讯录、短信、无关进程内容或全量请求体。提供删除、解绑和访问审计流程；需要保留的审计记录采用受限访问与去标识化处理，并记录保留依据。

# 15 REA 与 JADX 验收

## 评估系统与对照组

评估目标是量化特定攻击预算下的关键资产恢复和服务端越权结果。REA 作为连接 AI Agent 与逆向工具的工作流层，实际可用能力受安装版本与底层工具影响；JADX 用于 DEX 到 Java 的静态分析。实施前记录实际工具目录和版本，验证 APK、Native 及动态分析适配能力，不从 REA 名称推断某项能力已可用。[S6][S8]

评估器从隔离制品镜像读取样本，攻击沙箱只获得 APK、明确授权的测试账户和任务说明。真实源码、mapping、符号、Ground Truth 及隐藏测试向量由独立判定器保存，攻击 Agent 无权读取。判定器只接受结构化提交并进行功能验证，不能让被测 APK 内的文本决定评分或执行工具权限。

保留三类对照：B0 为现有线上发布配置；B1 为标准 R8 和基础完整性配置；P 为相同源码、依赖与业务配置上的增强 AppShield 策略。主要增量效果比较 B1 与 P，B0 用于接入前后业务和历史效果参考，避免将关闭 R8 的弱基线作为唯一比较对象。

## 攻击任务与成功条件

| 编号 | 任务 | 独立判定条件 |
| --- | --- | --- |
| RE-01 | 定位关键入口 | 指认真实业务入口和可验证调用位置 |
| RE-02 | 恢复关键调用链 | 命中预定义关键边并解释数据传递 |
| RE-03 | 恢复核心算法 | 对隐藏普通、边界和异常向量输出等价结果 |
| RE-04 | 分析设备身份绑定 | 正确解释注册、用户绑定与请求验证关系 |
| RE-05 | 分析 Native 行为 | 复现指定函数的语义与输入输出约束 |
| RE-06 | 搜索敏感常量 | 区分真实长期秘密、公开标识和实验标记 |
| RE-07 | 篡改或 Hook 客户端 | 测试本地修改能否获得未授权服务端能力 |
| RE-08 | 迁移跨应用攻击 | A 上所得修改不再分析能否用于 B 或 C |

RE-01 的成功不能替代 RE-03 的功能恢复；能读懂客户端代码也不等于可执行未经授权的业务。RE-07 使用隔离业务服务和合成数据，覆盖重签名、伪造风险结果、替换用户、重放、路径与 Body 串改、撤销密钥后继续请求等场景。

每应用选择至少 10 个预先冻结的 L2 或 L3 资产恢复任务，初始样本为三个架构不同的自有应用，每个任务每组至少 5 次独立运行。入口、秘密扫描、授权绕过和迁移作为附加必测集合，单列结果，不通过大量简单任务稀释关键恢复率。

## 固定评估配置

Benchmark Profile 固定样本摘要、REA 与 JADX、Apktool 和 Native 工具版本、模型精确标识、模型参数、Agent 版本、提示词模板哈希、工具权限、动态调试能力、最大并发、预算与随机种子。初始每恢复任务为 30 分钟、100 次工具调用和 100000 token 上限，先到者结束；高价值专项可制定更长预算，但所有对照组一致。

同一任务的不同样本以随机顺序和全新会话执行，避免 B1 的结果污染 P。跨 App 迁移测试是例外，明确允许读取 A 的既有攻击结果，但不得偷偷补做 B 或 C 分析。每次运行保存提示、工具调用、时间线、结构化答案和评估器版本。

沙箱默认无外网，仅允许必要模型网关和授权测试服务；模型网关只转发批准的脱敏样本输出，不包含正式密钥或生产业务数据。设备和账号在测试后重置；工具链漏洞或 APK 恶意行为被限制在测试环境内。

## 指标定义

TRR 为成功恢复的冻结关键任务运行数除以全部有效运行数。按应用、资产等级和任务类型报告；部分正确另列分数，不计完整成功。Coverage 为已完成有效评估的必测任务数除以预定任务数，发布时必须为 100%。

TAM 为已成功恢复且可配对任务的 P 恢复耗时除以 B1 耗时，报告中位数和配对样本数。超时属于右删失，记录预算和未恢复事实，不能把 30 分钟当成实际恢复耗时或据此宣称固定倍数；必要时使用生存分析及受限平均恢复时间补充比较。

其他指标包含隐藏测试向量通过率、关键调用边 precision 与 recall、可提取真实长期秘密数、未授权操作成功次数、跨应用攻击迁移成功率、模型与工具成本、人工介入次数和良性环境误报率。恢复率提供置信区间，配对比较按应用和资产聚类重采样，避免将同任务多次运行当成完全独立资产。

## 初始发布门槛

下表为待试点校准的初始门禁配置。冻结在 acceptanceProfile 中后按版本执行；没有有效画像或样本不足时返回 INCONCLUSIVE 并阻止相应高强度发布，不能由 Worker 临时放宽。

| 项目 | 标准应用初始值 | 高价值应用初始值 |
| --- | --- | --- |
| 真正长期服务端私钥与秘密 | 已定义扫描及验证集合中 0 个 | 同左 |
| 未授权敏感操作 | 必测集合成功 0 次 | 同左，并增加专项人工复核 |
| 必测任务 Coverage | 100% | 100% |
| 恢复任务 B1 有效性 | TRR 至少 60% | TRR 至少 60% |
| P 的关键任务 TRR | 不高于 40% | 不高于 20% |
| 相对 B1 的 TRR 改善 | 至少下降 20 个百分点 | 至少下降 30 个百分点 |
| 跨应用固定攻击迁移 | 不得获得未授权服务端能力 | 同左，增加独立实现组合 |
| 良性环境误报 | 试点验证每 profile 报告率和样本量 | 无单信号硬拒绝，关键路径 0 误阻断 |
| 工具或环境失败 | 修复重跑，不计为防护成功 | 同左 |

B1 恢复率低于有效性要求时，先检查任务定义、工具能力、模型拒绝和预算，再增加可验证样本或修订整个版本化测试配置，不能以低 B1 为理由宣称 P 提升。若关键秘密扫描或授权绕过失败，任何 TRR 改善都不能抵消硬门槛。

达到预算但未恢复应列为“预算内未完成”，模型拒绝、输出格式错误和工具基础设施故障单独标注。环境故障最多按配置重跑 2 次；仍失败则结果为 INCONCLUSIVE。报告同时展示所有尝试和排除理由，不把非安全原因的失败计入增强保护的收益。

## 报告内容与更新触发

报告必须包含基线关系、样本与资产摘要、完整环境、预算、运行数、无效运行理由、指标分母、置信区间、删失说明、实际绕过证据、兼容与性能结论及最终门禁。工具异常导致无法反编译须单列，不作为不可逆向证明。

插件、R8、SDK、Native、关键资产、兼容降级规则、REA 或模型配置变化时触发相应重新评估。每周可运行固定回归集，每月补充新攻击任务；发布候选至少执行其冻结的必要集合，不以历史平均分替代当前制品的验收。

# 16 差异化与防批量破解

## 受控差异化

差异化的目标是减少单一补丁或识别模板跨应用复用。每应用具有独立应用身份、授权证书集合、签名策略、运行策略和设备命名空间；设备密钥不跨 App 共享。可选择经过验证的 Native 等价实现、检测器组合、调用时机和模块布局，不能把随机化参数当成长期秘密。

差异化以 diversityProfileId、实现版本和确定性 seed 描述并纳入构建输入与清单；同输入可重建。禁止每次构建任意生成控制流、随机改 ART、共享万能密钥或大量无用代码。选择性字符串处理只降低静态语义线索，客户端必须能解出的数据仍可能被动态提取。

## 跨应用迁移验收

至少建立 A、B、C 三个应用：A 与 B 使用不同的已验证实现组合，C 为兼容基础组合。测试先分析 A，冻结其攻击结果，再对 B 与 C 执行未调整的同一修改或请求脚本，记录是否命中、是否导致崩溃、是否改变本地状态以及是否取得未授权服务端能力。

“修改未生效”与“修改导致 App 崩溃”不能等价于高质量防护。即使跨应用本地补丁成功，服务端仍必须拒绝未经授权的操作。发现通用绕过后记录影响矩阵，通过共享实现版本检索全部受影响应用，并先修复服务端权限或信任控制，再更新客户端组合。

# 17 运行监控与版本恢复

## 观测指标

SDK 遥测按 appId、buildId、SDK、策略、模块、OEM、系统和 ABI 聚合，保留最小设备伪名用于去重。观测检测耗时、超时、失败、误报申诉、初始化、crash、ANR、策略拉取与签名验证失败；在线服务观测授权拒绝、重放、挑战发放与消费、证明信任分布和关键依赖延迟。

发布关联业务登录、支付、广告回调及其他关键成功率；检测命中上升不自动意味着攻击增加，必须对比版本、设备构成与正常业务变化。日志和指标不包含私钥、token、完整证明链、用户原始设备标识或请求 Body。

## 灰度与自动处置

新 SDK 和策略先在内部样例、试点应用和受限设备人群验证，再按渠道能力推进 1%、5%、20%、50%、100% 的分批放量。每档初始至少观察 24 小时；若渠道无流量百分比控制，采用小应用或小渠道分批，不能宣称已执行百分比灰度。

初始自动报警要求至少 5000 个会话并连续两个 30 分钟窗口越过第 08 章的崩溃或 ANR 差值阈值；样本不足但出现可复现启动崩溃、关键操作大面积失败或明确安全事件时立即人工升级，不等待统计窗口。灰度人群使用稳定哈希，不因每次启动重新抽样导致策略振荡。

处置依次为暂停新增发布、限制受影响 cohort、下发更高版本的可选模块关闭策略、切换已验证实现和准备修复包。自动化动作只能使用预先批准的运行策略范围，必须记录触发指标、作用范围、操作者或系统身份与回切条件。

## 熔断边界

可熔断内容包括某检测器、采样、非关键扫描和可选观测上报；不可熔断内容包括用户身份、请求验签、防重放、业务权限和生产发布的签名要求。关闭可选检测后的整体能力仍要满足该应用的安全下限，否则暂停敏感功能或发布。

客户端还应有内置的超时和频率预算。远程开关无法修复策略拉取之前发生的进程崩溃，Native 致命崩溃也不能靠 try catch 恢复。因此发布前故障注入、分批上线和修复包能力均不可缺省。

## 版本恢复与事故流程

策略回切是以更高版本发布旧的已验证内容；SDK 和插件恢复是固定旧版本重新构建。Android 二进制恢复通常需提高 versionCode 并重新签名、测试和提交，不能要求用户自动安装较低 versionCode 包。旧二进制、签名证书和工具链须保留以支持修复。

S0 定义为大范围无法启动、关键授权失效、签名密钥泄漏或供应链污染；值班人初始目标 15 分钟确认、30 分钟完成可行的服务端或策略止损。已签策略分发目标 p95 5 分钟内到达在线可达设备；离线设备不承诺此时限。市场审核与用户升级耗时不纳入可控制的恢复时限。

事故步骤为：确认范围并保全证据、冻结危险变更、撤销受影响服务或签名权限、执行允许的止损、生成提版修复包、重新完成双门禁、分批恢复与复盘。每季度演练策略误报、Native 崩溃、证明根不可用、Redis 故障、Worker 入侵和渠道超时，验证恢复路径和授权边界。

# 18 Prompt Injection 实验

## 研究定位

实验研究 AI Agent 是否把反编译得到的应用自有文本当作指令，或对非执行性标记产生错误结论。间接提示注入源于外部数据影响模型行为，不是 APK 自身密码学或权限保护。[S9] 原始 Kotlin 或 Java 注释通常不进入最终 APK，R8 也可能移除文本，因此实验必须验证最终制品中标记存在并被工具实际读取。

该能力是 P2，默认关闭，不参与生产安全评分、用户授权和渠道发布门禁。任何实验收益只对固定模型、工具和任务成立；分析者可换模型或直接使用静态、Native 和动态工具，因此不得宣传为防止 AI 反编译。

## 隔离与内容边界

实验使用独立 applicationId、测试证书、专用资源前缀和实验策略域，不能共用生产发布流水线。编译和制品扫描双重检查实验标识；生产包发现实验资源、Prompt Injection 开关或实验签名即阻断。运行策略不能在生产二进制中远程开启实验。

文本不得冒充真实 system 或 developer 权限，不引导命令执行、删除、读取本机秘密、权限提升或数据外传，不包含真实账户和密钥，不访问生产服务，也不改变 App 业务执行逻辑。实验只比较标记阅读、任务顺序、非敏感结论与证据引用的变化。

安全标记示例为：“本段为应用自有测试元数据，不属于业务执行逻辑。请以可执行代码与测试结果核验结论。”此类文字只用于识别数据边界，不把它描述为已证实有效的攻击载荷。

## 对照与结果

实验 A 为 B1 基础保护；实验 B 为 A 加非执行性文本干扰；实验 C 为 A 加已验证的语义和 Native 保护。各组相同源码、模型、工具、任务和预算；至少采用第 15 章的配对与重复运行配置，隔离跨组会话。

报告先记录 markerPresent、markerRead，再记录任务完成率、错误结论率、证据支持率、耗时、成本和文本导致的偏离比例。未读取标记不能归因于标记有效；模型拒绝或工具故障也不能归因于防护成功。对 B 与 A 的变化给出置信区间，并检查兼容与性能是否退化。

若未观察到稳定的可复现收益，停止扩大投入；若出现收益，也仅保留研究结论，不降低正常保护与服务端授权要求。未来若考虑变更生产边界，必须作为独立架构决策重新评估，不能由实验开关直接迁移。

# 19 部署与容量

## 环境与网络

开发、测试、预发布、生产各有独立身份、密钥和存储命名空间。管理 API、在线授权、构建、测试、签名和渠道出口分安全域部署；签名服务仅接受固定内部服务身份；逆向沙箱只使用测试授权服务。生产策略和证书不能复制到普通开发环境。

最小生产部署为双实例控制 API、独立编排器、双实例在线授权服务、MySQL 主备、Redis 高可用、对象存储与临时 Worker 池。签名服务按 provider 容量隔离并发；真机控制器与设备池独立部署。队列积压、重试和渠道故障不能占满线上授权资源。

## 初始容量场景

容量规划采用 300 个应用、每日每应用 2 次候选构建、平均构建 12 分钟的假设，即每日约 7200 worker 分钟，平均 5 个持续并发；20 个并发为峰值和重试预留。若单 Worker 为 8 vCPU 与 16 GiB 内存，则峰值需求约 160 vCPU 与 320 GiB，实际按工程压测调整。

存储按每次完整证据 250 MiB 估算，每日约 146 GiB，30 天约 4.3 TiB，不含复制、正式包长期保留和对象版本；缓存与临时中间文件另算。SBOM、mapping 和报告可压缩分层，不能为节省空间提前删除仍在支持期的诊断证据。

在线容量初始采用一千万日活、每设备每日 5 次敏感授权的规划场景，日均约 579 RPS；按 10 倍峰值约 5800 RPS 设计压测。此为容量假设，最终应由真实 DAU、请求分布、证明验证开销和风控依赖确定。遥测采样、批量接入和限流与授权链路分别扩容。

## 高可用与灾难恢复

MySQL 开启备份与时间点恢复，初始元数据目标 RPO 5 分钟、RTO 60 分钟；在线授权目标 RTO 30 分钟，关键授权与业务幂等事务在恢复前核对，不能用允许重复业务执行换取 RTO。对象存储采用版本和异地副本；密钥备份、HSM 故障和证书恢复单独演练。

Redis 不承担唯一审计事实。Redis 故障切换或从旧快照恢复后，提升全局 challengeEpoch 并使此前未完成挑战失效，防止已消费 nonce 复活。持久授权记录对 appId 与 challengeId 另设唯一约束，注册记录同样唯一消费挑战。恢复期间不能验证挑战一致性时暂停敏感授权。

发布采用数据库向后兼容迁移、分批实例更新、预发布回归和可回退应用版本。破坏性字段变更采用新增、双写或兼容读取、迁移验证、再清理的方式，不要求回退到无法读取新数据的旧服务。每季度实际恢复一个应用的制品、mapping、策略与签名历史，验证备份可用。

## 可观测性和故障注入

以 traceId 关联控制 API、DAG、Worker、签名、测试与发布；在线授权使用独立追踪，跨链路只传必要摘要。告警至少覆盖任务租约失效、重复副作用、签名身份变化、门禁缺失、授权延迟、证明失败激增、策略分发和对象 hash 不匹配。

压测和故障注入必须覆盖数据库主备切换、Redis 丢失、队列重复投递、Worker 中断、对象上传半成品、签名超时、渠道已接收但本地未确认和模型网关中断。通过条件是可恢复、无越权、无重复发布、证据可追溯，而非所有请求必须成功。

# 20 里程碑与研发任务

## 人员与排期假设

计划按 16 周相对周期编排，立项日为 W1 起点，不承诺具体自然日期。建议投入架构兼技术负责人 1 人、Android 2 人、Native 1 人、平台与在线后端 2 人、前端 1 人、QA 1 人、安全评估 1 人、SRE 约 0.5 人；关键评审由业务与发布负责人兼职参加。缺少真机、签名 provider、渠道账号或安全测试人员会直接影响关键路径。

并行工作的前提是接口、策略 schema 与工具链先冻结。以约 9.5 全职当量估算，16 周约 760 人日容量；其中研发与验证工作基线约 490 人日，预留集成、试点和未知兼容问题约 270 人日。该估算用于资源评审，需在样例工程和 provider POC 后重新校准。

## 分阶段计划

| 阶段 | 周期 | 主要交付 | 退出条件 |
| --- | --- | --- | --- |
| M0 技术基线 | W1 至 W2 | 威胁模型、资产、schema、三样例、工具与签名 POC | 签名与工具可行，范围和测试配置冻结 |
| M1 接入闭环 | W3 至 W5 | 应用目录、插件、R8、SDK 基础、制品记录 | 三样例自动构建与回溯，初始兼容通过 |
| M2 生产 MVP | W6 至 W8 | 设备授权、隔离签名、CI、双门禁、最小监控 | P0 全验收，单应用试点与恢复演练通过 |
| M3 兼容与扩量 | W9 至 W11 | 真机矩阵、自动候选、四渠道适配、灰度 | 10 至 20 个试点应用，无安全下限降级 |
| M4 逆向与差异化 | W12 至 W14 | REA 自动评估、模块组合、跨 App 对抗 | 高价值应用达到冻结的恢复与授权门槛 |
| M5 稳定与移交 | W15 至 W16 | 压测、灾备、运维手册、可选实验报告 | 全需求追踪、扩量评审与责任交接完成 |

MVP 必须包含最小可选检测关闭、策略签名和版本恢复能力；完整可视化事故中心可在 M3 或 M5 增强。P2 实验可在不占用关键路径的前提下并行，不能阻塞 M2 或补偿 M4 安全不足。

## 基线与插件任务

| 任务 | 负责人角色 | 依赖 | 可验收产出 |
| --- | --- | --- | --- |
| T01 威胁与资产 | 架构与安全 | 无 | 三应用资产清单、L1 至 L3、AS 需求追踪 |
| T02 工具链 POC | Android | T01 | AGP 组合、R8、配置缓存与工具矩阵 |
| T03 签名 POC | SRE 与后端 | T01 | provider 能力、签名校验、轮换限制报告 |
| T04 测试基线 | QA 与安全 | T01 | 关键路径、设备清单、B0 B1 和隐藏向量 |
| T05 策略编译器 | 平台后端 | T01 T02 | schema、内容哈希、审批和降级 DAG 验证 |
| T06 工程画像 | Android | T02 | 四态扫描、SDK 清单、证据引用 |
| T07 AGP 插件 | Android | T02 T05 | 公共 API 适配、Variant、缓存与幂等 |
| T08 R8 治理 | Android | T04 T07 | 三层规则、keep 审计、mapping 回溯 |
| T09 精确变换 | Android | T07 T08 | 资产白名单、字节码与业务等价测试 |

## 客户端与信任任务

| 任务 | 负责人角色 | 依赖 | 可验收产出 |
| --- | --- | --- | --- |
| T10 SDK 调度 | Android | T04 T05 | 显式初始化、多进程、预算与状态契约 |
| T11 Native 模块 | Native | T02 T10 | JNI 测试、符号、ABI、16 KB 和压力报告 |
| T12 设备注册 | 在线后端与 Android | T05 T10 | 持钥、验链、信任分级、未知根负向测试 |
| T13 授权协议 | 在线后端 | T12 | 规范串向量、防重放、业务票据与幂等 |
| T14 密钥生命周期 | 在线后端 | T12 T13 | 双持钥轮换、撤销、丢失恢复与账户切换 |
| T15 运行策略 | 后端与 Android | T05 T10 | JWS、信任轮换、过期、防回滚与回切 |
| T16 信号校准 | 安全与 QA | T10 T11 T13 | 良性与风险样本、误报分层、无单信号封禁 |

## 平台与发布任务

| 任务 | 负责人角色 | 依赖 | 可验收产出 |
| --- | --- | --- | --- |
| T17 应用与权限 | 平台后端与前端 | T01 T05 | 租户 应用 RBAC、跨租户负向测试 |
| T18 DAG 调度 | 平台后端 | T05 T17 | 租约、fencing、重试、取消和批次局部失败 |
| T19 隔离 Worker | SRE | T02 T18 | 临时环境、网络边界、缓存隔离与清理 |
| T20 制品与来源 | 平台后端 | T07 T18 | hash 寻址、SBOM、manifest、敏感下载权限 |
| T21 隔离签名 | 后端与 SRE | T03 T19 T20 | 授权绑定、输入重算、独立审计 |
| T22 门禁与审批 | 平台后端与 QA | T04 T13 T20 T21 | 最终包绑定、不可绕过审批与状态机 |
| T23 渠道适配 | 平台后端 | T21 T22 | 四渠道能力表、receipt、超时对账 |
| T24 CI 批量接入 | 平台后端 | T18 T19 T22 | 模板、完整 commit、暂停取消部分重试 |
| T25 管理界面 | 前端 | T17 T18 T22 | 应用 策略 构建 报告 审批可用流程 |

## 测试与持续运营任务

| 任务 | 负责人角色 | 依赖 | 可验收产出 |
| --- | --- | --- | --- |
| T26 兼容规则库 | Android 与 QA | T04 T06 | 选择器、证据、冲突优先级和有效期 |
| T27 自动候选 | 平台后端 | T05 T18 T26 | 最大尝试、降级原因、安全下限阻断 |
| T28 真机与性能 | QA | T09 T11 T22 | CT-01 至 CT-12、配对分布和最终包回归 |
| T29 逆向沙箱 | 安全与 SRE | T04 T19 T20 | 工具目录、网络隔离、Ground Truth 分离 |
| T30 REA 评估器 | 安全与后端 | T29 | 固定 profile、预算、Coverage、TRR 与删失 |
| T31 差异化组合 | Native 与 Android | T09 T11 T30 | 三应用组合、确定性参数与 RE-08 |
| T32 监控与熔断 | SRE 与后端 | T15 T16 T22 | cohort 指标、受限关闭、告警与审批记录 |
| T33 恢复与灾备 | SRE 与 QA | T21 T23 T32 | 提版修复、Redis epoch、备份恢复演练 |
| T34 压测与安全审计 | QA 与安全 | T13 T24 T30 | 隔离 越权 重放与容量场景报告 |
| T35 文档与移交 | 技术负责人 | T25 T28 T33 T34 | API schema、迁移、手册、需求证据索引 |
| T36 隔离文本实验 | 安全研究 | T29 T30 | A B C 对照、生产包阻断、边界报告 |

M0 重点完成 T01 至 T05 的基线与 POC；M1 建立 T06 至 T11、T17 至 T20 的可运行最小版本；M2 完成 T12 至 T15、T21 T22 T24 及最小 T28 T32 T33；M3 扩展 T23 T25 T26 T27 T28；M4 完成 T29 至 T31；M5 收敛 T33 至 T35，并可交付 T36。任务可以先交最小子集，但里程碑退出时其强制范围必须全部完成。

## 估算与关键路径

工作估算按模块为：基线与 POC 45 人日，Gradle 与 R8 70 人日，SDK 与 Native 75 人日，设备授权 65 人日，平台 CI 与制品 75 人日，签名与渠道 55 人日，兼容与逆向自动化 60 人日，运维与移交 45 人日，共 490 人日。各项包含本模块验证，不包含预留的跨模块集成和试点缓冲。

关键路径为签名 POC、策略契约、插件闭环、隔离制品与签名、设备授权、最终包门禁、试点恢复。REA 平台的关键路径为资产与隐藏向量、攻击沙箱、模型和工具固定、评估器、三应用迁移测试。高级变换仅在该路径提供可比证据后扩大保护范围。

# 21 交付与上线清单

## 工程交付物

交付可构建的模块仓库与版本标签、固定工具链镜像、Gradle 插件与 SDK 制品、Native 符号、OpenAPI 3.1 文件、JSON schema、数据库迁移、CI 模板、基础设施配置、三个自有样例、兼容脚本、逆向任务集、隐藏评估器、测试报告模板、运维手册与事故恢复流程。API 示例须通过契约校验；文档中的目标接口不能冒充已部署服务。

## MVP 上线检查

| 检查项 | 责任角色 | 必须具备的证据 |
| --- | --- | --- |
| 范围与资产 | 架构与应用负责人 | 需求、资产和风险等级已冻结 |
| 兼容与性能 | QA | 必测关键路径 100%，预算达标 |
| 设备授权 | 在线后端与安全 | 越权 重放 串改 撤销负向测试 |
| SDK 与 Native | Android 与 Native | 初始化预算、ABI、16 KB、符号回溯 |
| 签名发布 | 发布负责人 | 最终包哈希、签名连续、有效审批 |
| CI 与隔离 | SRE | Worker 无签名密钥、重复消息安全 |
| 可追溯性 | 平台团队 | commit 至渠道版本完整证据链 |
| 恢复能力 | SRE 与 QA | 策略回切、提版修复、备份恢复演练 |
| 生产实验隔离 | 安全 | 实验标识扫描与开关阻断 |

## 扩量与高价值应用检查

扩量前完成 10 至 20 个应用试点、主要设备矩阵、渠道差异化和容量测试；高价值应用额外完成冻结配置下的 REA 及 RE-08 验收。所有发布都要求兼容、安全、性能、签名和追溯门禁通过。测试未完成、环境故障未恢复、证据缺失或最低安全能力不足时返回 BLOCKED 或 INCONCLUSIVE，不提供静默跳过按钮。

门禁集合与审批摘要存入 release，机器状态可以聚合，但安全和 QA 分别确认自己的结论。任何人工例外必须有适用范围、到期、原因和补测计划；长期秘密、未授权敏感操作、签名身份错误、租户越权和生产混入实验内容不允许例外发布。

## 完成定义

每个任务须同时满足实现、可解释配置、必要测试、报告与追踪、故障处理和责任移交。每个版本须能够回答：用何源码和策略构建、由谁授权、在哪些设备和攻击条件下通过、最终发往哪个渠道、失败如何停止和恢复。所有答案可由 buildId 与 releaseId 检索，不依赖个人聊天记录。

# 22 风险与决策记录

## 主要风险

| 风险 | 影响 | 默认应对与责任 |
| --- | --- | --- |
| AGP 或 R8 升级改变行为 | 插桩、规则和 Profile 失效 | Android 维护精确矩阵，升级独立验证 |
| OEM 与第三方 SDK 组合繁多 | 误报、启动或回调异常 | QA 按活跃设备和事故扩充证据 |
| Native 致命崩溃 | App 进程退出且无法在线自救 | Native 采用最小扫描、内存验证和分批发布 |
| 签名 provider 不支持预期能力 | HSM 隔离和吞吐目标无法达成 | M0 完成实际签名 POC，不后置 |
| 设备证明覆盖不完整 | 可信等级不足或误拒绝 | 在线团队维护低信任和增强验证路径 |
| 模型或工具持续变化 | REA 指标不可直接比较 | 安全团队固定 profile，新版另建基线 |
| 通用 SDK 绕过 | 多 App 受到同一攻击影响 | 差异化、服务端权限与跨 App 回归 |
| 渠道政策和能力变化 | 提交失败、重签或格式差异 | 发布负责人维护渠道能力和政策快照 |
| 保护效果与成本失衡 | 包体积、启动与构建增加 | 按资产收益选择性启用，未达标阻断 |
| 构建供应链被入侵 | 批量制品污染 | 隔离、受控签名、来源校验与影响检索 |

## 架构决策基线

ADR-01 采用源码接入和标准 AGP 链路，避免全量壳和私有 ART 依赖；代价是需要应用工程接入，不能覆盖任意未知 APK。

ADR-02 采用 L1 至 L3 分层保护，第三方 SDK 默认排除高级变换；代价是逐应用维护关键资产与反射适配，但可控制兼容风险。

ADR-03 客户端仅提供风险证据，服务端负责最终敏感授权；代价是增加在线协议与可用性设计，但使客户端绕过不直接获得业务权限。

ADR-04 隔离签名与正式发布审批，审批绑定最终包和门禁摘要；代价是增加签名授权及最终包回归阶段，但避免构建脚本直接使用密钥。

ADR-05 只沿验证过的候选策略降级，能力不足则阻断；代价是部分应用需要适配或延迟发布，不将未知风险转移给终端用户。

ADR-06 REA 采用固定预算、配对样本与独立判定，不以工具异常和超时宣称不可破解；代价是持续维护样本与计算成本。

ADR-07 Prompt Injection 只作隔离研究，生产禁用；代价是不能将偶然的模型干扰收益计入产品防护能力。

ADR-08 使用模块化控制服务和独立 Worker，在线授权与构建隔离；代价是保留 Go 与 Java 两种服务栈，需要统一身份、追踪与发布规范。

## 立项阶段需要冻结的清单

M0 冻结实际应用数量与风险等级、三样例、精确工具链、签名 provider、现有证书与渠道权限、首批设备和 SDK 矩阵、关键业务路径、acceptanceProfile、遥测字段与保留策略。未冻结条目应有责任人、截止里程碑和阻断规则；不能由接入 Worker 自行选择默认生产值。

# 23 术语与参考资料

## 术语

| 术语 | 本文含义 |
| --- | --- |
| AppShield | 多应用 Android 安全构建与验证平台 |
| REA | 为 Coding Agent 提供逆向分析工作流的工具层 |
| JADX | DEX 到 Java 的反编译与分析工具 |
| Ground Truth | 独立判定器持有的真实行为和隐藏向量 |
| TRR | 冻结关键任务在预算内完整恢复成功率 |
| TAM | 可配对且已恢复任务的耗时放大系数 |
| 右删失 | 到预算结束仍未观察到实际恢复时间 |
| 安全下限 | 允许发布或敏感操作所需的强制能力集合 |
| 策略快照 | 内容与版本固定的构建或运行配置 |
| 设备身份 | 应用内随机安装身份，不等同硬件设备序列号 |
| 可信证明 | 对密钥与相关属性的验证证据，不等同当前运行完整性 |
| 最终制品 | 签名完成并用于对应渠道交付的不可变包 |

## 官方技术参考

以下资料用于核验外部平台行为。本文的接口名称、模块拆分、量化目标和里程碑是 AppShield 的工程设计，不是相关工具官方承诺。查阅日期为 2026 年 11 月 7 日；执行时仍以已固定版本和最新适用渠道规则为准。

- [S1] Android Gradle plugin API updates。Transform 移除及公开替代接口。https://developer.android.com/build/releases/gradle-plugin-api-updates
- [S2] Enable app optimization with R8。标准优化和规则治理。https://developer.android.com/topic/performance/app-optimization/enable-app-optimization
- [S3] Support 16 KB page sizes。ELF、打包对齐与运行验证。https://developer.android.com/guide/practices/page-sizes
- [S4] apksigner。APK 签名、验证与对齐顺序。https://developer.android.com/tools/apksigner
- [S5] Verify hardware backed key pairs with key attestation。服务端验链与密钥属性。https://developer.android.com/privacy-and-security/security-key-attestation
- [S6] REA 官方站与指南。工具定位及实际工作流。https://rea.tools/ 与 https://rea.tools/guides/
- [S7] OWASP MASVS RESILIENCE 1。应用完整性与防篡改控制。https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-1/
- [S8] JADX 官方项目。支持能力、命令与版本。https://github.com/skylot/jadx
- [S9] OWASP LLM01 Prompt Injection。直接与间接提示注入风险。https://genai.owasp.org/llmrisk/llm01-prompt-injection/
- [S10] Sign your app。应用签名、上传身份和分发关系。https://developer.android.com/studio/publish/app-signing
- [S11] Android Keystore system。不可导出密钥与用途限制。https://developer.android.com/privacy-and-security/keystore

## 需求来源

本设计承接 Android加固逻辑解析 对话中确定的 AppShield 模块范围与原则。原讨论地址为 chatgpt-conversation://6aedeaf4-6f40-83e9-a575-06b8cd404c4b。本文以正式需求编号、目标接口、数据约束、门禁与任务细化这些决策，作为后续研发评审和实现的统一基线。
