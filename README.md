# AppShield 研发入口

Windows / macOS 本地 Android 加固客户端。

## 开发运行

环境：JDK21、Android SDK（platform36 / Build Tools35）、Gradle Wrapper。Android构建可在客户端选择JDK17。

```sh
./gradlew verify :desktop-app:bundleProtectionTools
./gradlew :desktop-app:run
```

Windows使用 `gradlew.bat` 执行相同任务。可选 `APPSHIELD_MAVEN_MIRROR=true` 使用预配置 Maven 镜像。

## 安装包与本地工具

```sh
./gradlew :desktop-app:packageDmg
# 在Windows构建机运行
gradlew.bat :desktop-app:packageMsi
```

macOS产物：`desktop-app/build/compose/binaries/main/dmg/AppShield-1.0.0.dmg`。应用版本0.1.0，macOS安装构建版本1.0.0。

安装包携带插件及其依赖、运行库与Native工具。选择工程后，客户端在任务副本中自动接入并构建签名，无需逐个修改业务工程；沿用原Wrapper，完成后清理副本。流程与证据见 [工程接入](docs/PROJECT_INTEGRATION.md)。Native使用 [CMake接入与验证](native/README.md)。

## 验证

```sh
./gradlew verify
APPSHIELD_ANDROID_TESTS=true ./gradlew -p shield-gradle-plugin test
APPSHIELD_RUN_E2E=true ./gradlew :desktop-app:test --tests com.appshield.desktop.EngineIntegrationTest
python3 native/tests/verify_native.py --ndk /path/to/ndk/28.2.13676358
```

端到端测试使用一次性测试密钥，并设置`ANDROID_HOME`、`APPSHIELD_JAVA_HOME`；开启E2E后会先打包本地插件与运行库。矩阵包含未接入工程的自动构建签名、外部Library、严格仓库策略和失败/取消清理。可额外设置`APPSHIELD_WORKSPACE_PROJECT=/path/to/project`及`APPSHIELD_WORKSPACE_MODULES=:library`执行现有工程的副本配置检查；再设置`APPSHIELD_WORKSPACE_BUILD=true`会用一次性测试证书执行完整业务构建、签名、最低版本和完整性核对，证据保存在`desktop-app/build/business-build-evidence`。客户端沿用所选工程自己的Gradle Wrapper，不固定8.13；无Wrapper时识别本地发行版，遇到多个版本要求选择。JDK默认按工程Gradle自动匹配。

运行库最低版本为API19，19/20模块自动选择兼容AES-GCM认证帧，保留业务minSdk。可用`python3 tools/verify_api19_crypto.py --jdk /path/to/jdk17`复现AOSP4.4 Java密码Provider宿主验证；该验证与Android设备验收分开记录。

当前保护接口适配AGP7.3–8.x；已执行Gradle7.4、7.6.3、8.2.1、8.13、8.14.2样例矩阵，实际组合与验收边界见实施记录。工程画像检查无需预先接入加固插件。

已实施与实际验收结果见 [实施记录](IMPLEMENTATION_STATUS.md)。

AI 逆向干扰实验首版：桌面“工程与保护范围”提供默认关闭的 Prompt Injection 开关和可编辑文本。开启后生成 DEX 提示类与 assets 文本，并核对最终 APK；实际干扰效果待测试。用法及对照步骤见 [工程接入](docs/PROJECT_INTEGRATION.md#ai-逆向干扰实验首版)。

| 文档 | 内容 |
| --- | --- |
| [简版方案](AppShield_Android_桌面加固工具_简版方案_V1.1.md) | 产品功能与交付要求 |
| [研发技术方案](DEV_DOCUMENT.md) | 实现、版本基线、兼容矩阵、M01～M12 研发任务 |
| [模块与本地文件接口](AppShield_API.md) | 桌面调用、插件任务、配置、产物、报告与错误码 |
| [工程规范](AppShield_STYLE.md) | 模块、代码、构建、运行兼容和测试要求 |

研发顺序：M01 工程与工具链 → M02 原 Variant 构建 → M03 R8 与逆向基线 → 各保护模块与桌面交付。

## 自动整数方法 VM 研发预览（2026-11-11）

客户端可自动选择并保护 Java/Kotlin 的32位整数算法，将原 JVM 方法体转换为自定义指令，由随包 Native 解释器执行。支持条件、循环、算术和位运算；对象、数组、调用、long/浮点等暂不支持。开关默认关闭，报告展示实际覆盖及跳过原因；不要求升级业务工程 Wrapper 或新增 NDK。用法、运行限制与验证边界见 [整数方法 VM v1](docs/INTEGER_VM_V1.md)，真实验收状态见 [实施记录](IMPLEMENTATION_STATUS.md)。
