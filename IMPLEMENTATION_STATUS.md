# 实施记录

版本：0.1.0 研发预览

## 2026-12-08 多 OEM 云真机兼容矩阵验收（覆盖五大厂商、Android 10–17）

- **测试对象**：与当日 32 位验证同源的完整加固样本包（`com.appshield.sample`，含 4 路多态字符串加密、Stage A/B + 认证快路径、四 ABI `libappshield_vm.so` 与方法级 VM `CoreAlgorithm#fingerprint(II)I`）及换签篡改包（Stage A）、同签同长度 1-bit 篡改包（Stage B）。
- **云真机实测结果（6 台有效机型全部 PASS，零崩溃、零误拒；另 1 台 Android 12 节点因云平台代理 120s HTTP 读取超时跳过）**：
  - **小米 / Redmi（HyperOS，Android 16 / API 36）**：首启 + VM `335263212` / 反射 / Intern 通过；强杀后认证快路径冷重启通过；换签包（Stage A）与同签 1-bit 篡改包（Stage B）均安装成功并在启动后立即拦截退出回桌面。
  - **小米（HyperOS，Android 17 / API 37）**：首启 + VM `335263212` / 反射 / Intern 通过；认证快路径冷重启通过；同签 1-bit 篡改包（Stage B）启动即拦截退出回桌面。
  - **OPPO（ColorOS，Android 16 / API 36）**：首启 + VM `335263212` / 反射 / Intern 通过；认证快路径冷重启通过；换签包（Stage A）启动即拦截退出。
  - **荣耀（MagicOS，Android 16 / API 36）**：首启 + VM `335263212` / 反射 / Intern 通过；认证快路径冷重启通过；换签包（Stage A）启动即拦截退出回桌面。
  - **vivo / iQOO（OriginOS，Android 15 / API 35）**：首启 + VM `335263212` / 反射 / Intern 通过；认证快路径冷重启通过；换签包（Stage A）启动即拦截退出回桌面。
  - **华为（EMUI，Android 10 / API 29）**：安装启动、认证快路径冷重启 + VM `335263212` / 反射 / Intern 通过；换签包（Stage A）启动即拦截退出回桌面。
- 全部测试包与云真机租用会话均已卸载与释放；结合本地 Android 13（64 位 + 32 位完整 APK）实机验证，当前已完成小米/Redmi、OPPO、荣耀、vivo、华为五大主流厂商及 Android 10 / 13 / 15 / 16 / 17 实机兼容闭环。

## 2026-12-08 32 位完整 APK 实机验收与云真机矩阵自动化脚本

- **云真机 / 本地多设备自动化验证工具（`tools/verify_device_matrix.py`）**：零第三方依赖 Python 工具，支持 `prepare`（基于已加固 APK 与测试签名自动生成换签、Stage A 改长度、Stage B 同长度翻 1 bit 三组已对齐并 v2/v3 签名的篡改包）与 `run`（支持单机/多台 ADB 或云真机隧道批量串行测试、可选 `--abi` 强制 ABI、可选 `--redact` 脱敏输出），每台设备自动覆盖 7 项检查并输出 `matrix-report.json` 与 `matrix-report.md`。
- **32 位完整 APK（`armeabi-v7a`）真机全链路验收（Android 13 / API 33，4 KB，7/7 全通过）**：
  - 以 `--abi armeabi-v7a` 流式安装含四 ABI `libappshield_vm.so`、4 路多态字符串加密、Stage A/B 认证快路径与方法级 VM（`CoreAlgorithm#fingerprint(II)I`）的完整加固包，确认 `primaryCpuAbi = armeabi-v7a` 且机内 APK SHA-256 严格匹配。
  - **首启与 32 位 VM**：冷启动 `267 ms`，进程稳定存活无崩溃，UI 核对 `VM fingerprint: 335263212`、`Intern: true` 与反射字段全部一致。
  - **认证快路径与覆盖升级**：连续 3 轮快路径冷启动 `213 / 194 / 214 ms`（p50 = **`213 ms`**，0 崩溃）；同证书 `-r` 覆盖升级保留 `uid` 与首装时间，冷启动 `232 ms` 无崩溃。
  - **三组篡改阻断（3/3 拦截、零品牌泄漏）**：换签包与 Stage A 改长度包均在 `RuntimeInitProvider0.onCreate` 抛出中性 `SecurityException: Verification failed (2)` 退出；Stage B 同长度 1 bit 篡改包在 `MainActivity.onCreate` 二级生命周期门禁处抛出中性 `SecurityException: Verification failed (2)` 退出，进程终止且崩溃日志无 `"AppShield"` 字样。测试包已自动卸载清理。

## 2026-12-08 Walle 多渠道写入接入桌面 UI / CLI 与端到端验证

- **桌面引擎与报告接入**：`ProjectSettings` 新增可选 `channels` 配置（兼容旧版 `project.json`）；`ShieldEngine.build()` 在 v2/v3 签名与主包完整性核验通过后，按配置批量生成 `artifacts/channels/app-<n>-<channel>.apk`，逐包校验回读渠道、16 KB `zipalign`、`apksigner verify`（证书 SHA-256 严格一致）及完整性清单，并在 `report.json` 记录 `walleChannels` 与 `WALLE_CHANNELS: PASS`；另新增 `ShieldEngine.writeChannels(...)` 支持对已有签名 APK 直接批量打渠道。
- **桌面 UI 与 CLI 入口**：`Main.kt` Section `02 本地签名` 新增「Walle 多渠道写入」输入框与可展开的「为已有签名 APK 批量写渠道」面板；CLI 新增 `--write-channels <已签名APK> <输出目录> <渠道列表> [Android SDK目录]` 与 `--read-channel <APK路径>`，输出结构化 JSON。
- **全量回归与渲染核验**：`APPSHIELD_ANDROID_TESTS=true APPSHIELD_RUN_E2E=true ./gradlew verify :shield-runtime:lintRelease --offline --console=plain` 通过（**88 项中 87 通过、1 项可选外部工程跳过、0 失败**，`lintRelease` 0 错误；`EngineIntegrationTest` 覆盖真实 `prodRelease` 签名包构建期生成 `xiaomi`/`oppo` 渠道包及 CLI 独立批量写入 `huawei`/`vivo` 渠道包，均通过真实 `apksigner` + `zipalign` + 完整性校验）；桌面 `--render-preview` 渲染通过（`out/walle-ui-preview.png`）。

## 2026-12-04 商用复杂应用 B 加固实测与五项通用补强（Java 17 模板串加密 + 两阶段并发完整性）

- **真实复杂包试测（商用复杂混合应用 B，多渠道 release 变体）**：
  - 使用干净主干 `v0.1.0-rc2` 无侵入自动接入多模块工程（AGP 8.2.1 / Gradle 8.2.1 / Kotlin 1.9.22 / JDK 17 / DataBinding + ViewBinding + kapt / 6 渠道 flavor / 7 进程 / 70.48 MB H5+WASM 资产），首次整包构建、对齐与签名验证通过（加固后 62.36 MB，较未加固基线 65.65 MB 减小 3.29 MB；11 个 `@JavascriptInterface` 方法全部保留；7 个中性 `RuntimeInitProvider0..6` 与 18 处二级生命周期门禁落地；7 场景静态防篡改核验 7/7 拦截）。
  - 试测暴露出两项 AppShield 通用缺陷与一项业务 R8 兼容阻塞：① 工程开启 `jvmTarget=17`，Kotlin 1.9 编译出的 246 处 `StringConcatFactory.makeConcatWithConstants`（`invokedynamic`）绕过 `LdcInsnNode` 拦截导致自有包残留 180+ 条明文串；② 173 项完整性清单原始字节达 **94.03 MB**，单线程同步校验存在撞破 2000 ms 启动门禁超时的风险；③ 原工程原先关闭混淆，开启 R8 后 37 个业务与第三方 SDK Gson 模型被裁剪/混淆，且复现 Hutool `ProviderFactory.createBouncyCastleProvider` 被 R8 改写为 `throw null` 问题。
- **已实施四项 AppShield 通用增强（保持 API 19+ 与原工程零改动）**：
  1. **Java 17 / Kotlin 1.9 `StringConcatFactory` 加密**：`ShieldStringTransformer` 新增 `InvokeDynamicInsnNode`（`StringConcatFactory.makeConcatWithConstants`）安全降级重写，复用方法内临时局部槽与 `StringBuilder` 保持精确 JVM 拼接语义（含 `char[]` 按 `Object` 格式化与 `\u0002` 额外 bootstrap 常量），将全部模板常量片段分发至现有 4 套多态 AES-GCM 解码器。
  2. **两阶段并发完整性校验 + 认证快路径 + `ThreadLocal` 密码器复用**：`ApkIntegrityVerifier` 实现关键/延迟分段与后台低优先级（`Thread.MIN_PRIORITY` + `Process.THREAD_PRIORITY_BACKGROUND`）2 线程独立 `ZipFile` 并发哈希；`ShieldIntegrity` 在 Stage B 全量通过后于 `noBackupFilesDir`（API 19/20 回退 `filesDir`）原子持久化绑定完整 APK 元信息与证书集合的认证标记 `.rt_state_v1`；后续冷启动命中快路径时 Stage A 仅同步验签、`FLAG_DEBUGGABLE`、ZIP 重名、173 项存在性与长度及 `AndroidManifest.xml`（0 额外线程/0 重复开包），DEX/SO/assets 全部交由 Stage B 后台异步复核，任一失败/超时立即删标记、撤销 `integritySeal`、清空缓存并触发中性 `SecurityException` + 200 ms `Process.killProcess` 兜底；`ShieldStrings` 复用 `ThreadLocal<Cipher/MessageDigest>` 降低冷启动解密开销。公开 `ShieldIntegrity.inspect()` 保持全量校验语义不变。
  3. **Gson `TypeToken` R8 Full Mode 通用保留**：Android 13 真机在切换子视图模式时捕获业务 ViewModel 构造匿名 `com.google.gson.reflect.TypeToken<MutableList<...>>` 抛出 `RuntimeException: Missing type parameter.`；已在 `PrepareShieldTask` 自动注入 `-keep,allowobfuscation,allowshrinking` 保留 `TypeToken` 及其子类泛型签名（不削弱混淆与裁剪）。
  4. **Walle 兼容 APK Signing Block 多渠道写入与只读读取**：`ArtifactPipeline.writeChannel/readChannel` 支持对 v2/v3 签名包流式写入/覆写 Walle `0x71777777` 渠道块且完整保留 v2/v3 验签、16 KB `zipalign` 与完整性清单；`shield-runtime` 新增零依赖 API 19+ 只读工具类 `ShieldChannel.read(context, fallback)`。
- **全量自动化回归**：`APPSHIELD_ANDROID_TESTS=true APPSHIELD_RUN_E2E=true ./gradlew verify :shield-runtime:lintRelease --offline --console=plain` 通过（**87 项中 86 通过、1 项可选外部工程跳过、0 失败**，`lintRelease` 0 错误；含新增 Java 17 `makeConcatWithConstants`、两阶段 Stage A/B + 认证快路径/删标记、以及 Walle Signing Block 真 `apksigner`/`zipalign` 与 `ShieldChannel` 单测）。
- **修复后复杂包复测与 Android 13 4 KB 真机全链路实测（原工程 698 文件前后 SHA-256 核对零变化）**：
  - 未修改原工程复测：加密字符串由 `2,618` 增至 **`3,047`（+429 段）**，4 套解码器均匀分布（`0:745 / 1:774 / 2:786 / 3:742`），自有包 `makeConcatWithConstants` 漏加密明文清零；真实 62.4 MB APK 宿主 JVM 5 轮均值：Stage A（4 项 / 21.32 MB）=`34.1 ms`、Stage B 并发（169 项 / 72.71 MB）=`67.4 ms`、全量并发=`95.6 ms`。
  - 独立临时副本注入最小 R8 兼容规则与第三方 SDK Hutool `ProviderFactory` 兼容修复，在 Android 13 / API 33（`arm64-v8a`，`PAGE_SIZE=4096`）真机实测完整业务、性能与对抗：
    - **核心业务与多进程**：冷启动弹出隐私并同意直达主页面；打开内置样例资源完成 WASM 渲染、交互与高清 PNG 导出（45,566 字节，`ok=true`）；切换轻量视图成功拉起独立转换子进程（主进程与子进程均通过启动门禁），WASM 转换分块回传落盘并完成页面渲染，全程零崩溃。
    - **10 轮配对冷启动与内存对比**（同一真机、同口径 `--no-incremental` 常规流式安装、各排除 1 次预热、隐私已同意态）：
      - 未加固基线（65.65 MB）：**p50 = 318.0 ms / p95 = 341 ms / mean = 322.2 ms**，PSS **154.0 MB**；
      - 两阶段 + 认证快路径 + `ThreadLocal` 密码器加固包（62.36 MB，94.03 MB 覆盖条目）：首次冷装启动 `1268 ms`，后续 10 轮 **p50 = 376.5 ms / p95 = 396 ms / mean = 379.8 ms**，PSS **123.0 MB**（**-31 MB**）；差值 **p50 仅 +58.5 ms（+18.4%）**，远优于 `<120 ms` 规划门槛，10/10 轮零崩溃零超时（注：此前通过 `.idsig` 走 ADB IncFS 增量安装测得 685–748 ms，系 FUSE 增量读取开销所致）。
    - **62.4 MB Walle 渠道包实机验证**：对加固后 APK 写入渠道块，`apksigner verify`（v2/v3）、`zipalign -c -P 16 4` 与 `ShieldChannel.readFromFile` 全通过；流式安装至真机稳定运行、零崩溃（单次冷启动 `355 ms`）。
    - **真机 Stage A / Stage B 三组对抗测试（3/3 阻断、零品牌泄漏）**：① 换签重打包（Stage A）在 `RuntimeInitProvider0` 抛出中性 `SecurityException: Verification failed (2)` 退出；② 同签修改受保护 Web 资产长度（Stage A）在 `RuntimeInitProvider0` 立即拦截退出；③ 同签同长度翻转受保护 Web 资产 1 字节（Stage B）在后台 `init-worker-b` 抛出中性 `SecurityException: Verification failed (2)` 并终止进程。
  - 测试包与临时文件已从真机卸载清理；正式签名覆盖升级、支付登录回归仍按发布流程待验。

## 2026-11-30 `v0.1.0-rc1` 正式签名商用混合应用 A 真机验收（Android 13 4 KB）

- **正式候选重建**：基于干净 `main`（`v0.1.0-rc1` 已打包 `AppShield.app` 工具包）与原工程既有正式签名配置构建正式签名候选 v9（37.27 MB；v2/v3 验签、`zipalign -c -P 16 4`、10 组 Gson 模型、115 项清单含 `AndroidManifest.xml`、2802 条 4 路多态字符串、17 处二级生命周期门禁与 7 处调试日志剥离均通过；原工程 447 输入核对零变化）。
- **真机升级与前向回退链（`online v3 → v0.1.0-rc1 v9 → 未加固 v10`）**：连接 Android 13 / API 33（`arm64-v8a`，`PAGE_SIZE=4096`）真机实测完整正式签名链：
  - `v3 → v9` 覆盖安装通过，保留 UID、首装时间及隐私同意状态，直接进入主页，10 轮冷启动零崩溃、零门禁误拒。
  - `v9 → 未加固 v10` 覆盖回退通过，保留 UID 与首装时间，直接进入主页，10 轮冷启动零崩溃。
- **真机 10 轮配对冷启动与内存对比**（同一真机、`am start -S -W TotalTime`，各排除 1 次预热）：
  - 未加固 v10（41.22 MB）：`TotalTime` **p50 = 294.0 ms、p95 = 325 ms、mean = 296.4 ms**；稳定 PSS 567 MB。
  - 加固 v9（37.27 MB，包体减小 **3.95 MB**）：`TotalTime` **p50 = 755.5 ms、p95 = 782 ms、mean = 752.9 ms**；稳定 PSS 487 MB。
  - 差值：**p50 增量 +461.5 ms（+156.97%），p95 增量 +457 ms（+140.62%）**；总体仍在 0.75 s 内且零崩溃/ANR，但超出 50 ms 原性能目标。根因是启动门禁在首帧前单线程同步 SHA-256 校验全部 115 个 APK 条目（约 35 MB DEX/SO/assets）；后续已于 2026-12-04 通过两阶段并发 + 认证快路径优化。
- 经真机人工复核确认核心业务暂未发现异常，当前 4 KB 灰度基线确认，下阶段规划见 [下阶段研发规划](docs/NEXT_PHASE_ROADMAP_2026-11-30.md)。

## 2026-11-30 `main` 基线收口与 macOS arm64 DMG 打包（`v0.1.0-rc1`）

- 整理并提交 `main` 代码基线（覆盖自动接入、多版本 Gradle/JDK、API 19、整数 VM、多点生命周期门禁、Manifest 完整性及 4 套多态字符串解码器）。
- Native 回归：`python3 native/tests/test_relro.py`（3/3）及 `python3 native/tests/verify_native.py --ndk <NDK 28.2>`（宿主 + `arm64-v8a` / `armeabi-v7a` 交叉验证）全通过。
- macOS arm64 桌面安装包：基于干净提交执行 `:desktop-app:packageDmg --offline` 构建并通过只读挂载核对（桌面 JAR 48 条目、插件 JAR 两份各 58 条目、运行库 AAR 均与测试产物一致，挂载镜像已弹出）。

## 2026-11-30 抗 AI 逆向增强（多态字符串解码器与语义特征剥离）

- **已实施（保持 API 19+、多模块与现有 `decodeMaterial`/`decode` 兼容）**：
  1. `ShieldStrings` 新增 4 套参数数量、顺序、类型与密钥重建算法各异的多态解码入口（`decodeLongs` 10 参纯 `long`、`decodeXor` 5 参反序 Base64url + 盐值、`decodeSub` 5 参乱序减法 + 逐字节可变位旋转、`decodeChunked` 8 参 Base64url + `int` + `long` 混合），全部 `allowobfuscation` 供 R8 混淆；`StringProtection` 按每条记录确定性分发到 4 套解码器，消除单一 4 参十六进制正则批量还原模式。
  2. 剥离运行库异常文案与后台线程名中的 `"AppShield"` / `"Protected string"` / `"AES"` 等自解释关键词（改为 `"Verification failed (1..5)"`、`"S1".."S8"` 与 `"init-worker-0"`）；`StartupManifestTask` 生成的进程门禁 Provider 中性化为 `com.internal.init.RuntimeInitProvider0..N` 与 `$packageName.runtime.init.0..N`。
  3. `ShieldConfiguration` 在未显式配置 `removeLogCalls` 时默认安全剥离 `android.util.Log.v`/`Log.d` 调试日志（保留参数求值副作用与已使用返回值，保留 `Log.i`/`w`/`e`）。
- **全量回归**：`APPSHIELD_ANDROID_TESTS=true APPSHIELD_RUN_E2E=true ./gradlew verify :shield-runtime:lintRelease --offline --console=plain` 通过（**82 项中 81 通过、1 项可选外部工程跳过、0 失败**，`lintRelease` 0 错误）。
- **商用混合应用 A 4 KB 模拟器实测**：
  - 构建统计：`ENCRYPTED=2802` 均匀分布至 4 套多态解码器（`0: 697`、`1: 704`、`2: 681`、`3: 720`），`LIFECYCLE_GUARDED=17`，`LOG_REMOVED=7`，`PRESERVED=20`；原工程 447 输入零变化。
  - 静态扫描：`AndroidManifest.xml` 中 `"AppShield"`/`"ShieldProcessProvider"` 命中 **0**（6 个中性 `RuntimeInitProvider0..5`）；最终 DEX 中禁用自解释品牌词命中 **0**。
  - 4 KB 设备运行：正常包冷启动弹出隐私并同意进入引导页、零崩溃；换签包立即在 `RuntimeInitProvider0` 以中性 `SecurityException: Verification failed (2)` 阻断且崩溃日志无 `"AppShield"` 泄漏。

## 2026-11-30 安全补强（多点生命周期门禁、Manifest 完整性与字符串印章联动）

- **已实施补强（保持 API 19+、多进程与 `attachBaseContext()` 兼容）**：
  1. `ArtifactPipeline` 与 `ApkIntegrityVerifier` 将 `AndroidManifest.xml` 纳入 `assets/appshield/integrity-v1.json` 哈希校验；`ShieldIntegrity.inspect()` 新增 `ApplicationInfo.FLAG_DEBUGGABLE` 检查（`DEBUGGABLE_FLAG_SET`）。
  2. `StartupManifestTask` 为每个 `ShieldProcessProvider0..N` 生成独立的 `onCreate()` 实现，消除对共享基类 `ShieldStartupProvider.onCreate()` 的单点依赖。
  3. `ShieldStringTransformer` 对 `includePackages` 内非静态 Android 生命周期入口（`onCreate`/`onResume`/`onStartCommand`/`onReceive`）自动注入 `ShieldStartup.verifyHost`（R8 允许混淆，非 `Context` 零开销跳过，正常已验包仅 1 次 volatile 读取；被删改或绕过启动 Provider 时现场触发 `requireClean` 阻断）。
  4. `ShieldStrings` 解密与运行期已验完整性印章联动：仅在 `ShieldIntegrity.inspect()` 返回 `CLEAN` 时写入非零 `integritySeal`；进入生命周期（`lifecycleEntered=true`）后若未持有效印章，`decodeMaterial` 直接抛出 `SecurityException`，同时保留纯 JVM 单测与 `attachBaseContext()` 前调用兼容。
- **全量回归**：`APPSHIELD_ANDROID_TESTS=true APPSHIELD_RUN_E2E=true ./gradlew verify :shield-runtime:lintRelease --offline --console=plain` 通过（**81 项中 80 通过、1 项可选外部工程跳过、0 失败**，含新增 Manifest 哈希、生命周期注入、Provider 独立入口与字符串印章单测）。
- **商用混合应用 A 4 KB 模拟器对抗实测**：
  - 构建统计：`ENCRYPTED=2802`、`PRESERVED=20`、`LIFECYCLE_GUARDED=17`；完整性清单增至 115 项并包含 `AndroidManifest.xml`；原工程 447 输入零变化。
  - 正常对照包：冷启动弹出隐私并同意进入引导页，零崩溃。
  - 攻击 1（复现此前 6 字节补丁 `ShieldStartupProvider.onCreate()` + 伪造签名）：在 `ShieldProcessProvider0.onCreate()` 被立即阻断。
  - 攻击 2（升级补丁 `ShieldStartupProvider` + 全部 6 个 `ShieldProcessProvider0..5.onCreate()` + 伪造签名）：在 `Application.onCreate()` 触发混淆后的二级门禁并抛出 `SecurityException`，进程退出。

## 2026-11-30 商用混合应用 A 4 KB 短期放行策略、前向回退与防二次打包复核

- **未加固业务包 16 KB 实测对照**：在 Android 15 / 16 KB 模拟器（`PAGE_SIZE=16384`）的系统默认、显式关兼容与显式开兼容三种模式下实测两份第三方未加固对照包：对照包 1 均在安装阶段失败（`INSTALL_FAILED_INVALID_APK: Failed to extract native libraries, res=-2`，`extractNativeLibs=false` 且 18 个 `STORED` `.so` 未做 16 KB ZIP 对齐，含 4 KB `libmmkv.so`/`libpl_droidsonroids_gif.so` 及 3 个 RELRO 重叠库）；对照包 2 可安装，但在三种模式下均在冷启动 1–2 秒内于 `InitializationProvider.onCreate` 崩溃（`SIGSEGV / SEGV_ACCERR`，崩在第三方广告库 `.init_array`，与 `libttmplayer_lite.so` 为同款 4 KB `PT_GNU_RELRO` 与 `.data/.bss` 同 16 KB 页重叠缺陷；该包共 9 个 `.so` 存在同类 RELRO 缺陷、14 个为 4 KB `PT_LOAD`）。据此确认 16 KB 崩溃系第三方 SDK 原生限制，决定**短期内不以原生 16 KB 兼容作为上线硬门槛**。
- **前向回退包演练（`FORWARD_ROLLBACK_APK` -> `PASS`）**：从原工程临时副本构建未加固、同正式签名的 v10 前向回退包（原工程 447 个输入核对无变化）。在 Android 14 / 4 KB 模拟器上对既有 `线上 v3 → 加固 v9` 环境执行 `v9 → v10` 覆盖安装：UID、首装时间、数据目录 inode 及全部 190 个本地数据文件（`shared_prefs` + `mmkv`）逐字节保留；连续两次冷启动均正常进入主页且无崩溃。
- **基础防二次打包复核与静态绕过评估（`BASIC_REPACKAGING_PROTECTION_REVIEW` -> `PASS_WITH_KNOWN_LIMITATION`）**：在 Android 14 / 4 KB 模拟器上实测 6 组用例：
  - 4 组篡改负例均验签安装成功并在启动时被启动门禁主动拒绝：正式 v9 仅换签；同证书测试签 v9 删除受保护 Web 入口文件；同证书损坏 `assets/appshield/integrity-v1.json`；同证书删除 `assets/appshield/integrity-v1.json`。未篡改的同证书对照正常弹出隐私并进入引导页。
  - **静态绕过实测**：直接对安全补强前的旧版 v9 `classes.dex` 中 `ShieldStartupProvider.onCreate()Z` 做 6 字节 Dalvik 补丁（`const/4 v0, 1; return v0; nop`）并换测试证书重签，装机后可绕过共享启动门禁；该问题随后已在上述「安全补强」中通过独立 Provider 入口、多点生命周期门禁与字符串印章联动完成修复。
- **当前 4 KB 放行状态**：`PENDING_TESTS`；代表真机全链路回归与同包配对性能持续按机型矩阵推进。

## 商用混合应用 A 正式签名 v9 的 4 KB 定向内测

- 两个独立 Android 14 arm64 模拟器均实测 4096 字节页，装机 APK 摘要匹配正式候选。全新安装通过隐私和引导，进入登录页后返回首页；从 Android 最近任务回到前台仍是同一应用进程；升级环境保留此前验证的 UID、首装时间和数据目录，3 次冷启动均进入首页。
- 第三方插屏与激励广告回调、系统文件选择器图片导入与导出 PNG 完整解码均通过，两环境日志均无业务进程崩溃或 ANR 记录。

## 商用混合应用 A 16 KB 启动分流诊断与备用广告链路评估

- 使用 v9 构建配方和测试签名，在临时业务副本中按实际页大小跳过不兼容 16 KB 的第三方广告 SDK 初始化分支后，在 Android 15 16 KB 隔离模拟器（关闭兼容模式）首装接受隐私条款进入主页，进程保持且无崩溃记录。
- 静态核对与 Android 15 / 16 KB 独立 `dlopen` 探针确认：当前 16 KB 阻塞点集中于上游第三方广告播放器 `.so` 的 4 KB `PT_GNU_RELRO` 与 `.data/.bss` 同页重叠，而支持 16 KB ELF 布局的备用广告 SDK 动态库均可通过独立 `dlopen`。

## 商用混合应用 A v9 正式签名演练

- 在隔离分支从干净检出构建正式签名候选 v9（原工程 447 个输入摘要一致，业务副本升级 MMKV 1.3.16 与 GIF 1.2.32），APK 验签、完整性及 18 个 arm64 ELF 装载段静态检查通过。
- Android 14／4 KB 隔离模拟器接受正式签名 v3 → v9 覆盖，保留 UID、首装时间、数据目录 inode 与核对的 127 个既有文件，启动进入首页；直接覆盖旧 v3 被系统按版本降级拒绝。
- Android 15／16 KB 隔离模拟器关闭页大小兼容模式后，测试签名与同一正式签名候选均在同意隐私条款后发生原生崩溃，回溯指向第三方广告融合 SDK 的播放器原生库（`SEGV_ACCERR`，独立 16 KB 加载探针复现）。
- 开启 Android TestKit 与桌面端到端测试运行 `verify :shield-runtime:lintRelease`，79 项通过、1 项可选外部工程测试跳过，Lint 0 错误、5 警告。Native 宿主测试及两种 ARM ABI 交叉验证通过。

## 生产就绪性复核（商用混合应用 A v8）

- 11 月 23 日，从隔离基线分支干净检出重建 v8 测试签候选，在 Android 13 4 KB 真机覆盖安装后，首页、短信验证码接收、作品编辑后冷重启重开、两次 PNG 导出均通过。
- 复核该重建包的 18 个 arm64 ELF：`zipalign -c -P 16 4` 通过，旧版 `libmmkv.so` 与 `libpl_droidsonroids_gif.so` 的 `PT_LOAD` 段 `p_align` 为 `0x1000`（与未加固对照包逐字节一致），其余 16 个库达到 16 KB 对齐门槛。
- 开启 Android TestKit 与桌面端到端测试运行 `verify :shield-runtime:lintRelease`，79 项通过、1 项可选外部工程测试跳过，Lint 为 0 错误、5 警告。Native 宿主测试和 NDK 28.2 的两种 ARM ABI 交叉验证通过。
- 当前产物保留 `PENDING_TESTS`，客户端构建报告将设备、性能、逆向和 16 KB 检查初始化为待验证。

## 2026-11-19 商用混合应用 A 正常启动、R8 兼容定位与覆盖升级

- 以测试证书从源码副本构建 v3 与 v4，两包签名、对齐和包内完整性核验通过；在 Android 13 4 KB 真机上完成 v3 → v4 同证书覆盖升级，保留 UID、首装时间与数据目录 inode。
- 通过未加固包、仅 R8 压缩对照与完整加固包的逐层对比，定位并验证了业务侧开启 R8 时的三类典型反射/泛型兼容问题：① Retrofit suspend 接口泛型签名与 Gson 数据模型字段被裁剪；② 第三方 SDK 依赖的 Hutool `GlobalBouncyCastleProvider.<clinit>` 可选 Provider 加载分支被 R8 改写为 `throw null`（替换可选加载路径后修复）；③ 登录/商品接口若干 Gson 模型缺少定向 `-keep` 规则导致请求缺参或列表泛型退化。
- 补齐业务副本定向 R8 规则与 Hutool 兼容路径后，保持三个保护包范围与 2802 条字符串加密／20 条编译期常量保留不变：在 Android 13 4 KB 真机完成 v5 → v7 → v8 同证书覆盖升级，保留 UID、首装时间与本地作品数据，验证短信验证码、商品列表、WebView 编辑器、冷重启数据持久化及激励广告后 PNG 导出均通过；原业务工程 449 个输入核对零变化。
- 重新执行 Android TestKit 与桌面端到端开关下的 `verify :shield-runtime:lintRelease`，80 项中 79 通过、1 项可选外部工程测试跳过、0 项失败，lint 为 0 错误 5 警告。

## 2026-11-13 商用混合应用 A 真实业务加固（构建与篡改阻断通过）

- 针对 6 进程多渠道混合架构真实业务工程（Gradle 8.2.1 / AGP 8.2.1 / Kotlin 1.9.22 / minSdk 26 / arm64），使用源码副本与一次性测试签名完成构建；原工程 449 个非派生输入核对零变化，未使用生产签名密钥。
- 修复渠道应用对接无渠道自有库：快照、接入、变换任务与索引统一绑定 `moduleVariants`，仅接受唯一 buildType/flavor 兼容匹配，歧义明确失败。修复库字符串变换移除 `ConstantValue` 但保留 Kotlin `const` 元数据导致下游 IR 编译失败的问题：库编译期声明显式保留，普通方法和消费方内联字符串继续保护；保留项不计入加密覆盖。
- 真实桌面引擎完整构建、对齐、签名、验签通过（37.18 MB）；记录 2802 条 `ENCRYPTED` 及 20 条 `KOTLIN_COMPILE_TIME_CONSTANT` 保留。完整性清单 114 项，含 3 个 DEX、18 个 SO 及全部 73 个原始 assets；原 Web 资产逐字节一致且均被覆盖。HTML/JS 未加密，VM 和 Prompt Injection 本轮关闭，未对第三方 SO 内部逻辑做加密或虚拟化。
- Android 13 / API 33 4 KB 真机实测：正常包冷启动至闪屏并保持进程；四个篡改负例（同证书修改 HTML、修改有效 DEX 调试文件名并修复 DEX 校验、向 SO 追加尾部数据、仅更换测试证书）均验签安装成功并在启动 Provider 明确拒绝并退出。测试包与临时文件已清理。
- `APPSHIELD_ANDROID_TESTS=true APPSHIELD_RUN_E2E=true ./gradlew verify :shield-runtime:lintRelease --offline --console=plain` 通过：80 项中 79 通过、0 失败、1 项未指定外部工程的可选测试跳过；lint 0 错误 6 建议。新增回归覆盖模块映射/歧义、真实 Kotlin 库常量 ABI 及 AGP 7 渠道应用/无渠道库签名、AGP 8 Kotlin 消费方最终 DEX 保护。
- macOS arm64 DMG 构建并只读挂载核对通过，整体保留 `PENDING_TESTS`。

## 2026-11-13 无线真机联调（独立样例通过，完整矩阵待验）

- 通过 ADB mDNS 连接 Android 13 / API 33 真机（支持 `arm64-v8a` / `armeabi-v7a`，页大小 4096），仅安装独立测试包，未操作用户业务应用。
- 原11月11日VM包实际启动失败：`UnsatisfiedLinkError / can't enable GNU RELRO protection / Out of memory`。NDK25的LLD14将RELRO尾端扩至0x8000，但最后LOAD仅到0x5518，在4KB系统只映射至0x6000，保护未映射页导致失败。已通过链接脚本补齐实际RELRO数据段，保留RELRO、16KB对齐和API19工具链；不通过关闭保护绕过。新增ELF检查覆盖4KB/16KB映射与相邻可写数据，旧SO明确被拒绝，3项边界回归及新四ABI检查通过。
- 修复后基线/VM包同源码、同临时测试证书。两者冷启动、Java/Kotlin字符串、反射、intern和`fingerprint(12345,17)=335263212`界面结果一致；正常进程保持。64位和32位ART各通过30314项JNI协议/边界检查，并对从本轮最终APK提取、摘要匹配报告的VM程序各完成10081组独立Java行为对照。
- 同证书修改受保护asset、仅更换签名证书两组合法签名APK，均在启动Provider报完整性拒绝异常且进程退出；重新安装正常包恢复运行。多进程仍未做此次设备验收。
- 同设备30组AB/BA交替配对冷启动，每次安装后排除一次预热，采用`am start -S -W TotalTime`：基线p50/p95为208/241ms，VM为208/231ms；p95增量-10ms（-4.15%），样例满足5%及50ms门槛。仅进程冷启动，未清OS页缓存；差值不作为加速结论，也不代表真实业务性能通过。
- 最终APK算法的ART shell进程微基准，30组、每组2000次、每条路径预热20000次：arm64 Java/VM中位单次0.0215/4.5713μs（约212倍），32位0.0265/5.8629μs（约222倍）。这个短整数方法的相对开销明显，高频保护范围仍须按实际业务评估；不是UI或业务耗时测量。
- 完整`verify :shield-runtime:lintRelease`通过：77项中76通过、0失败、1项未指定外部业务工程的可选测试跳过；lint 0错误6建议。Native宿主/双Android ABI回归、3项可移植性边界测试通过。修复版macOS arm64 DMG已构建并只读挂载核对，桌面/插件JAR逐ZIP条目一致，运行库AAR字节一致，四ABI库与真机测试APK一致。
- 本轮测试包与手机临时探针已清理，只读DMG已弹出。交付与证据位于`out/device-validation-20261113/`，修复安装包`AppShield-VM-DeviceFix-macOS-arm64.dmg`。11月11日DMG保留为历史故障样本，不再作为当前VM运行通过的版本。API19/20、16KB真实设备、32位完整APK安装、多进程、业务整包/升级/长稳及Hook/逆向收益仍待验；整体保留`PENDING_TESTS`。

## 2026-11-11 整数方法VM首版（已交付预览，设备验收待完成）

- 插件将自有包内支持的32位整数方法编译成自定义栈指令，替换原方法体为参数入槽与`ShieldVm.execute`调用；支持算术、位运算、比较、条件、循环及窄整数转换。构造器、long/浮点、对象/字段/数组/调用、switch、同步与异常处理方法明确跳过；精确选择未保护或零覆盖时构建失败。
- 客户端增加默认关闭的VM开关、类/前缀/精确方法选择，报告与界面显示逐方法覆盖和原因。编译材料按方法派生编码种子，属于可逆编码，未宣称不可恢复。
- 运行库AAR预置四ABI Native解释器，目标工程无需新增NDK构建。关闭时排除VM库；开启时最终APK按原有Native ABI集合裁剪VM库，防止仅32位业务被新增库误标为64位。开发AAR采用NDK25.2以支持32位API19；64位最低API21。
- 实际JNI独立探针30314项检查通过，含有符号边界、Java溢出/移位、零除、分支、循环、坏程序和执行预算。新增核心C++的ASan/UBSan检查通过；原Native主机/双Android ABI回归通过。四ABI新库已独立核对JNI导出及16KB ELF LOAD对齐。
- Java/Kotlin编译器真实JNI行为对照、完整verify及lintRelease通过：77项中76通过、0失败、1项未指定工程的外部业务测试跳过。VM开启的发布AAR/插件与签名链路覆盖Gradle7.5/AGP7.4.2/API19、7.6.3/AGP7.3.1/API20、8.2.1/AGP8.2.1/API21、8.14.2/AGP8.11.1/API21；普通插件TestKit另覆盖Gradle7.4、8.13。修复AGP7/8 packaging getter签名变化及TestKit嵌套构建输出竞争/宿主Gradle API泄漏。
- 同源码指纹、同测试证书APK配对完成：基线JADX仍可见循环、乘法、无符号移位与条件异或；VM包对应位置只保留参数和`ShieldVm.execute`调用，35条编码指令摘要与报告一致。精确选择1方法保护1方法，15个不支持方法记录原因。此结果不是抵抗自定义解码器/Hook的证明；程序编码仍可恢复。
- DMG构建成功并只读挂载核对：桌面JAR、插件JAR全部归档条目与测试版本一致，插件依赖目录一致，运行库AAR包含正确四ABI库和JNI类。交付位于`out/integer-vm-v1/`，包含安装包、同源码APK对照、SHA256与验证证据。用法及运行预算见`docs/INTEGER_VM_V1.md`。
- 当前ADB未连接，尚无此次VM的Android设备运行、API19/20真机、16KB设备、Hook或配对性能证据。每次调用有数组分配与解释开销，1000万条执行预算超出会抛异常，不宜未经测量直接覆盖高频方法。Windows/macOS Intel安装包仍待构建验收；新增宿主JNI测试构建脚本目前支持macOS/Linux，Windows宿主测试支持待补。

## 2026-11-10 REA问题第一轮修复

- 自动合并Manifest变换为各声明进程生成独立非导出Provider；启动检查在线程执行、等待最多2100ms，仅CLEAN放行。异常、失败、取消和超时拒绝启动；isolated/app-zygote服务明确拒绝构建。attachBaseContext及更早静态初始化不在门禁之后。
- 按任务/模块/位置派生AES密钥，主密钥不再进入调用；材料以两个份额分发，缩小运行库keep范围。原脚本匹配0，但适配脚本仍恢复88/88表达式、51种明文、83种密钥；尚不能宣称阻止离线恢复，方法级VM/Native转换未实现。
- 独立业务测试明确开启Prompt Injection，ML Kit新包快照及最终DEX/asset提示检查均通过；原样本保留。新增Compose打包工具目录输入，修复运行库更新后安装包仍复用旧工具的缓存问题。
- 两个集成开关及真实ML Kit构建开启的verify/lint通过：70项、0失败/跳过（桌面30、插件18、运行库22），lint 0错误6建议；额外设备测试样例构建通过。保留原Wrapper/API19支持，真机19/20未验收。
- Android13设备独立样例验证：正常包冷启动成功且进程保持；同测试证书修改完整性覆盖asset的包、仅换测试证书的包均在启动Provider抛出完整性拒绝异常。测试包已卸载，设备原ML Kit未改动。单次冷启动269/283ms仅为观察值，没有配对性能结论；多进程设备验收未执行。
- 证据与交付目录`out/rea-fix-20261110/`，含静态恢复、设备日志、测试计数与开启实验的新业务APK。当前为修复预览，不标记核心业务防逆向验收通过。

## 2026-11-10 REA逆向实测复核

- 用户交付API19 ML Kit APK的REA报告已复核；样本SHA-256与交付一致，9份Evidence文件摘要及各自APK/包内SO身份核对通过。复用导出代码，独立重跑报告解码器：匹配表达式88/88恢复成功、83个不同密文、51个不同明文、1个不同密钥，与报告逐条一致；不将Java展示位置数等同于构建时134条变换记录。
- 已确认字符串调用直接分发完整密钥，运行库整体keep暴露统一入口；主要业务仍可静态理解。源码交叉核查确认自动接入尚未生成`ShieldIntegrity.inspect`运行入口及检查失败处置；清单/运行库已打包与桌面签名验证通过不代表运行时防篡改生效。
- 本样本Prompt Injection关闭，不能用来判断开启时的实验效果；提示文本即使开启也不能替代实际保护。当前未达到核心逻辑防逆向验收要求，既有64项测试证明实现与构建兼容范围，不证明上述攻击受阻。
- 用户确认桌面已勾选后追查：本机保存配置及已有桌面任务快照均为开启；该被分析APK来自独立`WorkspaceExternalProjectTest`，临时`ProjectSettings`没有读取桌面配置，沿用默认关闭。包内无提示asset/DEX类，不能将该测试包状态解释为用户未勾选，也尚无证据说明界面丢失设置。下一轮须另存开启实验的复测包并绑定开关、任务和APK身份。
- 本轮仅复核与文档更新，未修改保护实现，未重新构建、安装或运行APK。优先修复完整性执行链，再评估字符串材料分发与选定方法保护；真机篡改/重签名阻断、Hook、性能仍未验收。详见[复核记录](docs/REA_REVIEW_2026-11-10.md)，独立结果`out/rea-review-20261110/verification.json`。

## 2026-11-10 API19/20运行库适配

- 运行库最低版本降至19；插件按每个Variant的实际minSdk为19/20模块生成v2 AES-256-GCM记录。新帧在128位tag保护下包含上下文长度、完整上下文与原UTF16码元，先完成认证再解释上下文；旧Provider使用IvParameterSpec且不调用其缺失的AAD SPI。21+保留v1外部AAD，解码器继续兼容原v1，缓存加入协议身份，未引入第三方运行时依赖。
- `splitSourceDirs`访问隔离到API21类且调用前检查SDK；完整性核心、桌面最低版本预检和新证书策略覆盖19起。旧21策略仍可解析，在19/20无匹配区间时失败，未放宽证书集合或内容哈希检查。
- AOSP4.4 BC原始578份Java源码及平台JAR均固定SHA-256，宿主用当前生产解码器通过旧参数/AAD边界、UTF16和IV/密文/tag/上下文/密钥篡改验证。只排除依赖Android JNI的摘要服务注册，让缓存摘要使用宿主SHA256；原AES/GCM实现未改。工具`tools/verify_api19_crypto.py`，证据`out/api19/aosp-provider.json`；此项不是Android设备验收。
- 真实ML Kit已完成一次保护构建、签名和验签，aapt2确认minSdk19；首次验收脚本仅适配旧sdkVersion字段而失败，已支持新版minSdkVersion后重跑全量。原依赖utilcodex1.30.1从JCenter镜像校验并缓存到工程已声明的mavenLocal，版本与业务仓库不变，记录`out/api19/legacy-repository-cache.json`。
- 最终`verify :shield-runtime:lintRelease`通过：64项、0失败/跳过（桌面30、插件16、运行库18），lint无错误。ML Kit最终证据已归档，134条字符串为v2、minSdk19、v1/v2/v3验签、完整性、原Git差异/状态核对及副本清理均通过；测试证书签名APK位于`out/api19/mlkit-signed/artifacts/app-0.apk`。另含minSdk19/20样例完整签名及v1/v2格式字面量/静态初始化/intern测试。
- `out/api19/AppShield-API19-macOS-arm64.dmg`已导出，包内12项制品核对通过（JAR逐ZIP条目字节、AAR文件摘要）；打包客户端移除JDK环境变量后实际检查原工程成功。附原始Provider宿主、构建/签名/源码核对证据及SHA256。API19/20真机、OEM、性能验收未完成；下方2026-11-09的API21限制为旧版历史记录。

## 2026-11-09 ML Kit逻辑父模块修复

- 任务`afcd7e83`的Gradle7.5检查成功；失败于AppShield对不存在的`translate/internal`调用`toRealPath`。该目录为`:internal:chooserx`的逻辑分组，真实子模块位于`../internal/chooserx`。现仅在副本中创建逻辑父模块和空模块目录，保留原路径关系；真正缺失的Android模块或叶模块继续明确报错，并检查逻辑父目录的并发变化。
- 原ML Kit工程的配置级自动接入已通过：Gradle7.5/AGP7.4.2/Kotlin1.7.20，app及外部chooserx；原配置与最低版本保留。该应用`minSdk19`低于现有运行库API21基线，新增创建副本前的明确最低版本诊断；API19/20适配未完成，业务整包加固/签名尚未通过。
- 最终完整`verify`60项全部通过、0失败/跳过（桌面30、插件15、运行库15）。新增Gradle7.5/AGP7.4.2、外部`:internal:rules`及不存在的父目录样例，完整加固、对齐、签名、验签与应用/库DEX明文移除核对均通过；原父目录仍不存在。ML Kit实际接入及minSdk19预检均通过，原工程/外部模块Git差异摘要与状态一致。证据`out/virtual-parent/`，其中ML Kit只通过配置和预检诊断，样例签名与业务整包分开记录。
- 修复版`out/virtual-parent/AppShield-VirtualParentFix-macOS-arm64.dmg`已导出，附SHA-256及验证记录。包内桌面/插件JAR逐ZIP条目字节核对一致（容器重封装/时间戳变化），其余插件依赖和运行库文件摘要一致；打包客户端在移除两个JDK环境变量后实际检查原ML Kit工程成功。

## 2026-11-09 Native路径兼容修复

- 用户真实构建任务`dd5820d4`已正常使用Gradle7.4，失败于`:app:buildCMakeRelWithDebInfo[arm64-v8a]`。业务CMake将`CMAKE_SOURCE_DIR`直接拼入`-fmacro-prefix-map`；客户端的`Application Support`引入空格后被拆参，非网络或Wrapper版本问题。
- 任务根含空白字符时，源码副本改放无空白临时根；日志、配置、签名和产物仍在原任务目录。持久化随机归属token与实际位置，所有终态及启动恢复核对后清理外部副本；Windows外部根限制所有者ACL。无需改原业务CMake。
- Gradle失败摘要优先显示编译器具体错误及任务名，或`What went wrong`中的依赖解析原因；保留异常链和完整日志，避免只显示含Wrapper URL的外层错误。
- 最终完整`verify`58项全部通过、0失败/跳过。三个未接入工程签名矩阵改用含空格客户端存储，验证外部副本成功/失败/取消清理；新测归属不匹配时拒绝删除和启动恢复、底层编译/网络诊断。
- 修复版DMG已导出`out/native-path-fix/AppShield-NativePathFix-macOS-arm64.dmg`，附SHA-256、Native编译证据、日志和验证摘要；包内桌面JAR所有ZIP条目内容与测试制品一致（打包重封装），插件依赖和运行库逐字节一致。
- 使用失败任务公开快照的副本对真实13模块工程执行`externalNativeBuildRelease`，保留含空格Native输出目录：原Gradle7.4/AGP7.3.1/NDK23.1下arm64-v8a编译成功，生成`libsentencepiece.so`及`libsentencepiece_train.so`，原源码指纹核对通过。仅Native编译，无业务APK签名/设备验收；证据`desktop-app/build/business-workspace-evidence/native-compilation.json`及configuration.log。

## 2026-11-09 实际业务整包构建补充

- 某真实多模块工程构建进入 R8 阶段，定位原因为第三方语音 SDK AAR 与业务本地同包源码存在 23 个重复编译 class 条目（`app/libs` 的 `fileTree` 仍包含已被注释显式依赖的 AAR），需由业务按实际意图排重；仅完成诊断，未修改原工程。

## 已实施

| 模块 | 实际能力 |
| --- | --- |
| 桌面客户端 | Compose Desktop界面、工程画像、任务副本自动接入、Gradle/JDK自动检测、模块/Variant/保护包选择、双密码本地签名、后台构建、取消、日志和任务记录 |
| APK处理 | DEX/SO/assets完整性清单、压缩方式保持、对齐、签名、验签、当前证书集合核对、最终哈希与待验报告 |
| Gradle插件 | AGP原Variant接入、R8、应用/一方library白名单AES字符串变换、常量/日志处理、mapping与多APK索引 |
| Android运行库 | API19+ AES-GCM（19/20兼容认证帧）、原始UTF16/intern、LRU、编译签名策略、ZIP/哈希/身份/超时检查；设备验收另计 |
| Native保护 | C++17显式字符串隐藏、JNI/C导出白名单、独立调试符号、ELF与16KB检查、选定纯整数算法VM原型 |
| 工具包 | 本地Maven插件/运行库制品、Native源码与CMake工具、工程接入说明 |
| AI逆向干扰实验 | 默认关闭的桌面开关、可编辑提示文本、DEX保留类与assets、最终APK文本存在性核对、实验标记与待评估结果 |

Native字符串采用编译期字面量隐藏；整数VM原型按选定函数手工适配。对应实现与测试范围见 [Native说明](native/README.md)。

## 2026-11-09 自动工程接入

- 最终完整`verify`通过：55项、0失败、0跳过（开启Android/E2E及实际业务工作区配置烟测）。四条签名流水线、五种Gradle的原有TestKit矩阵均通过；本次源码镜像按共同父目录组织以缩短Windows路径。
- 自动接入macOS arm64 DMG已导出至`out/auto-integration/AppShield-AutoIntegration-macOS-arm64.dmg`，附SHA-256、验证汇总和实际工程画像/接入证据。包内10个插件JAR及运行库AAR与测试工具逐字节一致；打包客户端在移除两个JDK环境变量后实际检查13模块工程成功。
- “开始保护构建”自动复制当前工作内容到任务镜像；覆盖外部模块、包含构建与Android外部输入，TUIKit兄弟目录连同共享脚本复制。临时init脚本通过Gradle托管classpath加载随包插件和Maven依赖，保留目标Gradle/AGP/Kotlin；不改原工程配置、Wrapper或业务仓库。
- 应用加入随包AAR，自有库加入其中的编译类；已有插件接入复用。原工程和外部输入复制及交付前核对指纹，锁放在客户端存储。成功/失败/取消清理副本，下次启动清理中断残留；保留workspace/auto-integration诊断与原有APK/mapping/签名报告。
- 定向7项验证已通过：未接入的Gradle7.6.3/8.2.1/8.14.2真实加固签名，以及已有Kotlin/Java/flavor多模块8.13签名；Groovy/Kotlin/旧buildscript入口、严格仓库策略、外部模块、DEX明文移除与运行库保留。8.2.1另验证编译失败、主动取消后的清理及原内容指纹不变；3项工作区测试覆盖路径重定位、软链接物化/安全清理和重启恢复。
- 对真实 13 模块多根商业工程执行配置级自动接入：识别 13 个 Android 模块，复制原工程与外部兄弟模块两个输入根，自动接入主应用与架构模块；原 Gradle 7.4、AGP 7.3.1、Kotlin 1.9.22 与 JDK 17 配置通过，原工程源码指纹保持一致。
- Native字符串宏/CMake目标/算法VM仍显式适配；任意自定义任务硬编码的外部输出及动态输入需按具体业务验证。当前原工程预检仍执行其Gradle配置代码，可能产生工程自身的派生缓存；客户端不写入接入配置，画像缓存改放客户端诊断目录。

### 原有验证记录

- 三模块编译；运行库AAR构建与本地发布。
- 桌面APK处理、提示存在性及工具链选择17项、运行库15项宿主测试通过；加上桌面端到端4项、工作区4项和插件15项，共55项测试通过。
- 插件15项测试通过，包含五个Gradle版本的真实Android Gradle TestKit flavor构建。
- 桌面引擎端到端执行真实prodRelease工程的保护构建、清单生成、对齐、签名、验签、证书核对和报告生成。
- 真实Android样例完成Java/Kotlin/R8与Native联合构建，指定的4个ASCII目标明文扫描无残留；两ABI Native符号索引生成。
- NDK28.2普通/LTO：arm64-v8a、armeabi-v7a的明文4→0、导出白名单、ELF LOAD对齐、build ID/debuglink及独立符号源码行恢复通过。
- Native主机行为向量、真实JVM JNI调用、线程/生命周期测试通过；主机ASan/UBSan验证通过。
- macOS arm64应用启动、Compose界面渲染检查、应用包和研发DMG生成。

## 2026-11-09 Prompt Injection 实验首版

- 用户授权添加简单实验功能；桌面开关默认关闭，文本最多8192 UTF-8字节，不修改App业务调用路径。
- 仅应用模块生成 `com.appshield.generated.ShieldAnalysisNotice.TEXT` 与 `assets/appshield/ai-analysis-notice.txt`；R8保留提示类，生成包排除字符串加密。关闭时不生成这两项。
- 最终签名APK检查asset原始字节和DEX中的MUTF-8文本/类描述符；提示asset纳入完整性清单。报告标记 `experimental=true`，`markerRead/effectiveness=NOT_EVALUATED`，交付仍为 `PENDING_TESTS`。
- `APPSHIELD_ANDROID_TESTS=true APPSHIELD_RUN_E2E=true ./gradlew verify` 通过：33项、0失败、0跳过（运行库15项复用未变更的既有测试结果）。实际Android TestKit覆盖R8后的开启/关闭、中文、emoji、引号、换行、反斜杠与NUL；桌面端到端完成真实构建、签名、存在性核对与设置持久化。
- macOS arm64 `:desktop-app:packageDmg` 通过；工具包内插件JAR与测试过的构建产物逐字节一致。
- 打包后的应用通过 `--render-preview` 启动并渲染，已目视确认实验入口可见且默认未勾选；截图在 `out/prompt-injection-v1/desktop-preview.png`。
- 一次性测试签名APK已用JADX 1.5.5反编译，提示类及完整中英文文本可见；没有进行实际模型干扰效果或新增真机验收。
- 本轮交付在 `out/prompt-injection-v1/`：研发DMG、已签名样例APK、提示文本、反编译源码、报告及SHA-256。端到端原始证据：`desktop-app/build/e2e-evidence/dfab106a-7e9c-4b2f-a4d8-2afcdb574ff3/`。

## 2026-11-09 安装版 JDK 路径修复

- 修复桌面精简运行时被作为构建JDK默认值的问题；完整JDK检测、macOS系统查找、目录选择和旧配置恢复已实施。输入`.jdk`、`Contents/Home`、`bin`或启动器时规范化为完整JDK真实目录；校验java/javac及JDK最低版本17。
- 检查工程、保护构建和签名统一使用规范化路径；错误提示包含实际目录。已备份并修正本机保存的javaHome，保留工程与实验配置。
- 两个集成开关开启的verify通过：36项、0失败、0跳过。新增3项覆盖精简运行时/JRE/旧JDK排除、目录别名/引号/空格/中文、旧配置恢复；真实端到端先检查工程，再从bin输入完成构建签名。
- 修复版DMG构建通过；取消 `JAVA_HOME` 与 `APPSHIELD_JAVA_HOME` 后运行打包应用，实际自动找到本机arm64完整JDK17并完成界面渲染。Windows检测逻辑未做实机验证。
- 修复版：`out/prompt-injection-v1/AppShield-PromptInjection-v1-JDKFix-macOS-arm64.dmg`；SHA-256记录在同目录checksums.json。

## 2026-11-09 工程Gradle自动检测（首轮历史记录）

- 默认启用 `autoGradle`；选择/修改工程目录后显示Gradle版本与来源，每次检查和构建前重新解析。保留手动安装目录选择。
- 首轮只验证并接受8.13，其他版本被拦截；该限制已由下述多版本实现取消。Wrapper原配置、缓存及 `GRADLE_USER_HOME` 继续保留。
- 新增5项覆盖工程切换、Wrapper优先、版本/配置错误、已完成缓存与残留半成品、手动bin/启动器路径；两个集成开关开启的verify通过，共41项、0失败、0跳过（未变更模块复用既有有效结果）。
- 真实端到端使用包含中文/空格路径的样例副本与Gradle8.13 Wrapper，手填旧目录故意无效，已通过检查工程、保护构建及签名；报告实际Gradle版本为8.13。证据：`desktop-app/build/e2e-evidence/9bd2a489-998c-40eb-95e6-636d7513b140/`。
- 实际验证命中了本机Wrapper缓存；首次网络下载及Windows实机检测未验收，不扩展现有AGP/Gradle支持矩阵。
- macOS arm64 DMG构建成功，更新版已导出至 `out/prompt-injection-v1/AppShield-PromptInjection-v1-AutoGradle-macOS-arm64.dmg`，同目录checksums.json记录摘要；保留JDK修复与Prompt Injection实验。

## 2026-11-09 多版本Gradle与工程画像

- 业务工程沿用原Wrapper，不再精确锁定8.13；手动发行版从实际gradle-core JAR识别版本。无Wrapper且本地/缓存包含多个版本时要求明确选择，不擅自挑选其他工程的版本。
- `autoJava`按工程配置和Gradle运行兼容性选择完整JDK；桌面JVM单独运行。保护插件使用AGP7.3公共API，覆盖7.3–8.x共有接口，JVM11与Kotlin1.6元数据；运行库用JDK17编译Java8字节码，旧R8枚举参数解析问题已通过真实构建回归。
- 独立工程画像不依赖预先应用加固插件，输出实际Gradle/AGP/Kotlin/JDK/R8、模块与接入状态。画像调用临时关闭按需配置和配置缓存，保护构建保留工程设置；不修改Wrapper或业务源文件。
- `APPSHIELD_MAVEN_MIRROR=true APPSHIELD_ANDROID_TESTS=true APPSHIELD_RUN_E2E=true ./gradlew verify` 通过，51项、0失败、0跳过。TestKit覆盖：Gradle7.4/7.6.3 + AGP7.3.1，Gradle8.2.1 + AGP8.2.1，Gradle8.13/8.14.2 + AGP8.11.1；检查Kotlin构建脚本、R8、实际AES字符串变换、DEX/asset提示文本及关闭实验后的干净产物。
- 桌面真实签名流水线覆盖Gradle7.6.3、8.2.1、8.13、8.14.2，含未接入插件时的独立检查、显式测试接入、原Wrapper构建、对齐/签名/验签与最终提示核对。端到端输入绑定实际发布JAR/AAR/POM/module，防止缓存复用旧制品的结果；证据在 `desktop-app/build/toolchain-evidence/` 与 `desktop-app/build/e2e-evidence/`。
- 13 模块真实商业工程独立画像通过：Gradle 7.4、AGP 7.3.1、Kotlin 1.9.22、R8 3.3.83、JDK 17.0.13，共 13 个 Android 模块，检查前后工作区状态一致。
- macOS arm64多版本DMG已生成；打包应用在取消两个JDK环境变量后，使用自身精简运行时实际完成上述原工程检查，并完成界面渲染。包内插件JAR、运行库AAR与测试制品逐字节一致；输出 `out/multi-gradle/AppShield-MultiGradle-macOS-arm64.dmg`，附画像、验证汇总与SHA-256。
- AGP7.3以下、AGP9.x保护接口以及其他业务/Kotlin/Native组合未宣称通过；Native、Windows/macOS Intel、设备、性能及AI实际干扰效果继续按既有待验项记录。

## 验收任务

| 任务 | 验收内容 |
| --- | --- |
| Windows x64 | 工程构建、MSI安装升级、Native交叉编译、取消与路径测试 |
| macOS Intel | 对应架构应用包、启动、签名构建与安装升级 |
| Android设备矩阵 | API/机型/ABI、首装升级、反射/序列化/JNI、多进程及4KB/16KB环境 |
| 商用保护评估 | 固定预算的核心逻辑恢复、字符串提取和校验绕过对比 |
| 性能与长稳 | 配对冷启动、包体、内存、长时间运行及崩溃/ANR回归 |
| 发布身份 | Windows正式代码签名、macOS Developer ID签名与公证 |
| 产品流程 | 顺序队列、自动接入补丁、设备验证/报告导入及图形化导出 |
| 覆盖审计 | 完善独立DEX变换覆盖核对、必需资产漏保护门槛及构建身份复核 |

产物签名与包内完整性通过后标记 `PENDING_TESTS`，完整设备、性能及逆向验收后再进入可交付状态。
