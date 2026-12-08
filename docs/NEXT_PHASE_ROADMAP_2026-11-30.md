# AppShield 下阶段研发规划

编制日期：2026-11-30  
基线版本：`v0.1.0-rc2`（基于 `v0.1.0-rc1` 实测通过：81/82 自动化测试通过、`lintRelease` 0 错误、Native 双 ABI 通过、商用混合应用 A 在 Android 13 4 KB 真机 `v3 → v9 → v10` 升级/回退及人工业务复核通过）。

---

## 一、架构红线（兼容性优先原则）

结合对开源方案 `XopProtector` 的架构对照与真实业务（含 18 个第三方商业 SDK、Capacitor/WebView 混合架构）的真机经验，下阶段所有新能力必须遵守以下红线：

1. **禁止 `ProxyApplication` 替身壳与 ART 内部内存回填**：不替换业务 `Application`，不依赖 Android 各大版本私有的 `DexFile` / `ArtMethod` 偏移，避免系统大版本升级与多进程初始化顺序崩溃。
2. **禁止 `Dobby` / `dlopen` inline hook 与成品第三方 `.so` `.text` 强行加密**：避免触发国产 ROM SELinux/W^X 拦截或第三方商业风控库（穿山甲/快手/阿里系）自校验崩溃。
3. **禁止运行库引入 `c++_shared` 冲突**：Native 运行库坚持 `c++_static`，且未开启 VM 时最终 APK 不打入任何 `.so`。
4. **禁止无分级的一刀切 RASP 杀进程**：环境风险检测仅采用公开只读信号，必须支持「仅上报 / 降级 / 阻断」策略分档，避免误杀正常真机用户。
5. **保持最低兼容底线与原工程只读**：维持运行库 `minSdk 19`、AGP 7.3–8.x 源码副本自动接入、不修改原工程 Wrapper 与业务源码。

---

## 二、下阶段优先级规划

### P0：生产体验优化与批量发版工程化

#### 1. 两阶段 / 并行启动完整性校验（压低冷启动增量）
- **现状痛点**：Android 13 4 KB 真机 10 轮配对实测显示，37.3 MB 商用混合应用 A 加固包冷启动 `TotalTime` p50 为 `755.5 ms`，较未加固基线（`294.0 ms`）增加 `+461.5 ms`；根因是 `RuntimeInitProvider0` 在首帧前单线程同步对全部 115 项（约 35 MB DEX/SO/assets）执行解压和 SHA-256 哈希。
- **目标方案**：
  - **阶段 A（首帧前同步，目标 `<100 ms`）**：校验安装包签名证书集合、`FLAG_DEBUGGABLE`、应用身份、`integrity-v1.json`、`AndroidManifest.xml` 与 `classes*.dex`。
  - **阶段 B（首帧后后台多线程并行）**：并行哈希大体积 `lib/*.so` 与 `assets/*`；任何一项失败、缺失或超时立即撤销运行期 `integritySeal` 并按 fail-closed 策略终止进程。
- **验收门槛**：同一 37 MB 级真实业务真机 10 轮配对冷启动 p50 增量压至 `<120 ms`；篡改 `.so` / `assets` 负例仍在数秒内稳定阻断。

#### 2. Walle 兼容 Signing Block 多渠道写入
- **目标方案**：在 APK v2/v3 签名完成之后，支持按渠道列表向 APK Signing Block 写入 Walle 兼容渠道块，不破坏原有签名主体、无需重复编译加固。
- **兼容约束**：严格校验 v2/v3 验签通过与 `zipalign -c -P 16 4` 对齐保持；提供轻量只读 `ChannelReader` 工具类。
- **验收门槛**：同一加固 APK 批量输出小米/华为/OPPO 渠道包，`apksigner verify` 全部通过，真机读取渠道准确。

#### 3. 跨平台桌面交付与正式签名
- **目标方案**：在 Windows x64 构建机完成全量 `verify`、Native `--android-only` 交叉验证、含空格/中文路径工作区 ACL 与 `packageMsi` 实机验收；接入 macOS Developer ID 签名/公证与 Windows 正式代码签名。

---

### P1：高兼容性的防护深度升级

#### 4. AndResGuard 式资源路径混淆（默认可选）
- **目标方案**：仅原地缩短 `resources.arsc` 全局字符串池中的 `res/**` 文件路径（如 `res/drawable-xxhdpi/foo.png → r/a/b.png`），同步移动 APK 内对应条目并输出映射文件。
- **兼容约束**：
  - **不加密 `resources.arsc`**，保持其 `STORED` 映射方式；
  - **不修改资源 ID** 与 `R.string.*` / `R.id.*` 名称（保障 `getIdentifier` 与第三方 SDK 资源查找）；
  - 默认白名单保留 `res/mipmap*/**`（桌面图标）及通知/快捷方式图标路径。
- **验收门槛**：真机图标、通知、第三方 SDK 弹窗图片全部正常显示，APK 体积持平或缩小，解包目录语义显著弱化。

#### 5. 显式 API 敏感 Assets 加密 + 混合应用 WebView 公开 API 解密
- **目标方案**：
  - **显式拒绝高风险 `AssetManager` 透明 Hook**；
  - 提供 opt-in 构建期指定目录加密（AES-GCM + 绑定运行期 `integritySeal`，自动跳过需要 `openFd` 的音视频等媒体文件）；
  - 提供 `ShieldAssets.open(context, path)` 及面向 Capacitor/WebView 混合应用的公开 API 拦截适配器（基于 `WebViewClient.shouldInterceptRequest` / `WebViewAssetLoader`），在内存中解密 `assets/public/` HTML/JS。
- **验收门槛**：以商用混合应用 A 为样板验证解包后 `assets/public/` 无明文 JS、真机 WebView 编辑器加载与导出无异常且帧率无明显退化。

#### 6. 数据驱动渐进扩展方法级 VM + 三态配置契约
- **目标方案**：
  - 汇总真实复杂业务包中 `VM_SKIPPED` 的跳过原因直方图（Top-N 阻塞算子/边界），按真实命中率每次补 1–2 个高收益能力（如 `long`、基本类型数组、简单静态/实例字段或受限方法调用），不靠拍脑袋堆指令；
  - 引入清晰的三态配置契约（`UNSET / OFF / ON`）与参数冲突即失败校验，聚焦保护鉴权/计费/核心算法白名单方法。
- **验收门槛**：纯 JNI 公共接口不变、4 ABI 16 KB/4 KB RELRO 校验全过、双 ART 行为对照 100% 一致、保护白名单不引起高频热点性能退化。

---

### P2：可观测性、轻量对抗与远期专项

#### 7. 轻量只读 RASP 与结构化排障诊断
- 仅使用公开只读检测信号（如 `Debug.isDebuggerConnected()`、可选证书固定/代理检测），默认仅上报或按业务配置分档，绝不误杀正常设备。
- 保留中性对外错误码（`Verification failed (1..5)`），同时支持可选结构化本地诊断码，便于灰度期间快速区分业务自身崩溃与加固拦截。

#### 8. 16 KB 原生兼容远期专项（不阻塞短期 4 KB 发版）
- 当前已实测证实未加固业务包在 Android 15 16 KB 设备上因第三方 SDK（穿山甲 `libttmplayer_lite.so`、快手 `libsgcore.so`、华为 `libHuaweiMediaCreativity.so`、FFmpeg 等）的 4 KB `PT_GNU_RELRO` 与 `.data/.bss` 同页重叠或 4 KB `PT_LOAD` 同样失败。
- 后续视应用商店强制时间表推进两条路线：① 跟踪/切换支持原生 16 KB 的上游 SDK（如优量汇直连分流）；② 仅在充分隔离实测确认不触发第三方风控的前提下，再评估是否提供可选的 ELF `PT_GNU_RELRO` 兼容性修复工具。

---

## 三、复杂业务包试测重点观测清单（基于当前 `v0.1.0-rc2`）

接下来基于当前版本试测最复杂的业务工程时，建议按以下清单记录现象，便于定向排障与反哺下一阶段研发：

| 阶段 | 重点观测项 | 常见风险信号 |
| --- | --- | --- |
| **1. 工程画像与自动接入** | Gradle / AGP / Kotlin 版本、多模块数量、是否存在外部兄弟目录 / 虚拟父模块 / 自定义 `buildSrc` / 含空格 CMake 路径 | `TOOLCHAIN_UNSUPPORTED`、模块 Variant 映射歧义、自定义任务硬编码路径 |
| **2. R8 压缩与反射兼容** | 第三方 SDK 初始化、Retrofit/Gson/Fastjson 序列化模型、Kotlin `const` 跨模块引用、自定义 View/反射工厂类 | 启动失败无原生崩溃、接口返回 `null`、`ClassCastException`（多为缺少定向 `-keep`） |
| **3. 启动门禁与多进程** | `AndroidManifest.xml` 声明进程数、是否存在 `isolatedProcess` / `useAppZygote` 服务、主进程与推送/广告子进程冷启动 | 报错 `INTEGRITY_UNSUPPORTED`、子进程拉起超时或 `Verification failed (1..5)` |
| **4. 性能与包体** | 最终 APK 大小、核心 `classes*.dex` + `.so` + `assets` 总大小、真机冷启动 `TotalTime` 与未加固对照差值 | 大包（>60 MB）首帧前同步哈希接近 2100 ms 超时阈值（直接决定 P0-1 的紧迫度） |
| **5. 核心业务与覆盖升级** | 线上旧版同证书覆盖升级（UID 与本地数据保留）、登录/支付/WebView/音视频/广告/前后台切换 | 升级丢登录态、WebView/原生交互异常、第三方 SDK 风控异常 |
