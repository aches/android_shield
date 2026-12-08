# AppShield Native 保护基础

当前范围为自有 C++17 target 的显式字符串隐藏、精确导出与调试符号治理，以及需要手工移植的纯整数函数 VM 原型。入口不扫描或自动改写第三方代码。[Android 样例](../samples/android/app/src/main/cpp/CMakeLists.txt) 已通过 Gradle `externalNativeBuild` 接入此 helper，插件采集生成的 `.appshield.json` 产物索引；其他业务 target 仍需显式配置 CMake 接入与导出清单。

## CMake 接入

```cmake
add_subdirectory(path/to/appshield/native appshield-runtime)
add_library(my-core SHARED core.cpp)
appshield_protect_target(my-core
    STRING_SEED 0x12d86a709bf345ce
    SYMBOL_DIRECTORY "${CMAKE_BINARY_DIR}/private-symbols"
    EXPORTS JNI_OnLoad Java_com_example_NativeCore_calculate my_core_c_api)
```

`STRING_SEED` 必填，接受最多 16 位的十六进制整数。构建任务应生成并保存这个值，重建时复用；值不具有密钥保密性。`SYMBOL_DIRECTORY` 可省略，默认在当前 binary directory 的 `appshield-symbols/<CONFIG>`。`EXPORTS` 必须列出全部精确 C 符号，禁止通配符和重复；错误配置在构建时失败。函数仅接受本工程创建的、尚未处理过的 `SHARED` target。所有保留入口也必须声明默认可见性，例如：

```cpp
extern "C" __attribute__((visibility("default")))
int my_core_c_api(int value) { /* ... */ return value; }
```

JNI 名称注册保留实际的 `Java_...` 名称，动态注册保留 `JNI_OnLoad` 和 SO 间实际使用的 ABI。目标必须是自有代码；隐藏第三方库所需的导出可能破坏加载。当前 CMake 实现支持 Android/Linux ELF 和 macOS Mach-O，使用 Clang/GCC、CMake 3.22+ 与 Python 3.9+。

**Windows 与 macOS 主机均可通过 Android NDK 交叉编译 Android ELF SO。** helper 按目标平台 `ANDROID` 进入 ELF 分支，不以主机 `WIN32` 排除构建；objcopy/strip 使用所选 NDK 的 CMake 工具路径，Windows 路径保留 `.exe`，命令通过 `VERBATIM` 和 Python 参数数组传递，不经 shell 拼接。导出清单接受 LF/CRLF 与 UTF-8 BOM，链接脚本由 CMake 写入明确的换行。Windows 原生 PE/DLL **目标**的符号与调试文件处理尚未实现，与 Windows 主机交叉编译 Android SO 是不同能力。Windows 主机实际构建与客户端验收仍待执行，不能将静态审查或 macOS 路径测试记为 Windows 实测。

ELF 处理会保留未剥离 SO、生成 `.debug`、剥离分发 SO 并加入 `.gnu_debuglink`。构建后独立解析 ELF，检查精确导出、ABI、build ID、符号剥离、debuglink CRC 和所有 LOAD 段至少 16384 字节对齐。JSON 索引绑定 SO、未剥离副本、调试文件及导出清单的 SHA-256。macOS 使用 export list、dSYM 和 strip，并生成相同用途的索引；不将 Mach-O 验证当作 ELF 验证。

Android NDK 必须由调用工程选定；helper 使用该工具链的 objcopy/strip，不会从系统 PATH 误选主机工具。独立符号与未剥离文件包含源码、路径与可读符号，应作为私有诊断产物保存。16 KB ELF 对齐通过不代表 APK ZIP 对齐或 16 KB 设备运行已通过。

## C++ 字符串

```cpp
#include <appshield/string.hpp>

void request() {
    auto endpoint = SHIELD_STRING("https://internal.example.invalid/v1");
    call_api(endpoint.c_str());

    auto bytes = SHIELD_STRING("用户🙂\0tail");
    consume_bytes(bytes.data(), bytes.size()); // 长度包含中间 NUL，排除末尾终止符
}
```

`SHIELD_STRING` 的字面量必须在编译期可求值，按 `char` 字节编码，UTF-8 不重新转码。必须用具名 owner 持有解码结果；`.data()`、`.c_str()` 和 `.view()` 对临时对象被删除，避免最常见的悬空指针。owner 不可复制，可移动；移动后原缓冲清零，析构时以 volatile 写和编译器屏障擦除缓冲。每次调用独立持有，没有共享明文缓存，支持线程并发和静态初始化。指针或 view 仍不能超出 owner 生命周期，业务复制到其他缓冲后的擦除由业务方负责。

编码数据强制 constexpr 生成。独立、noinline 解码函数以 volatile 读取编码字节与 seed，避免优化器将解码折叠成明文字面量。最终分发 SO 仍须进行明文扫描；Release 与 LTO 测试会同时检查正向基线确实含有目标文本，以及保护产物中无目标文本。

此方案使用编译期 XOR/确定性字节流隐藏明文，**不是保密加密或认证加密**。seed、算法与编码数据都在进程可用范围，逆向者能静态恢复或动态截获文本。仅显式调用点生效；未处理的字符串、其他模块中的副本、资源和日志都可能保留相同文本。擦除仅覆盖 owner 自己的内存，不能保证编译器寄存器、调用方副本或崩溃转储无明文。

## 选定函数 VM 原型

`appshield/vm.hpp` 提供 `Instruction`、`constexpr encodeProgram()` 和非内联 `execute()`。样例将订单指纹函数手工改写为 19 条编码指令，基线 C++ 函数不编入保护分支。VM 支持 8 个 uint32 寄存器、最多 4 个输入、1–1024 条指令；包含输入、常量、加法、异或、乘法、循环左移、逻辑右移、按位与及返回。算术遵守模 2^32，移位量取低 5 位，逐条解码且在返回前擦除寄存器缓冲。错误 opcode、寄存器、输入、长度、指令预算和缺少返回都有显式状态。

这属于**特定样例的指令虚拟化原型**，不是通用 C/C++ 函数自动变换。当前不支持分支、循环、内存访问、外部调用、浮点、异常或任意业务函数签名。没有 LLVM pass、完整控制流混淆、自动覆盖清单或逆向耗时达标结论。需要保护其他算法时，应先明确选定函数语义，再手工移植与独立输入输出配对；仅 `-O3`、隐藏符号或 strip 不记作算法混淆。

## 本地验证

```sh
python3 native/tests/verify_native.py \
    --ndk "$ANDROID_NDK_HOME" \
    --java-home "$JAVA_HOME"

python3 native/tests/verify_native.py \
    --ndk "$ANDROID_NDK_HOME" --java-home "$JAVA_HOME" \
    --lto --build-dir native/build/verification-lto
```

脚本只依赖 Python 标准库；需要 CMake、Ninja、JDK 和主机 C++ 编译器。macOS 默认查找 Android SDK 的 CMake 3.22.1，并用 `java_home` 定位 JDK；可通过 `--cmake`、`--ninja`、`--java-home` 覆盖。省略 `--ndk` 仅做主机验证。给定 NDK 后，固定 Android API 21、`c++_static`，分别交叉编译 arm64-v8a 与 armeabi-v7a。`--lto` 在主机启用 CMake IPO；Android 通过样例专用 ThinLTO 选项避免旧 CMake 的 gold 链接器注入。

Windows 主机使用 `--android-only`，跳过不在此实现范围内的 Windows PE/DLL host 库和 JVM 加载测试；此模式不需要 JDK 或主机 C++ 编译器，但仍需要 Python、CMake、Ninja 和 NDK。脚本按当前主机选择 `windows-x86_64/bin/llvm-nm.exe`、`llvm-symbolizer.exe`，不会误用其他主机的工具；SDK 定位支持 `ANDROID_SDK_ROOT`、`ANDROID_HOME` 和 Windows 默认的 `%LOCALAPPDATA%/Android/Sdk`。例如 PowerShell：

```powershell
python native/tests/verify_native.py --android-only `
    --ndk "$env:ANDROID_NDK_HOME" `
    --cmake "$env:ANDROID_HOME/cmake/3.22.1/bin/cmake.exe" `
    --ninja "$env:ANDROID_HOME/cmake/3.22.1/bin/ninja.exe" `
    --build-dir "native/build/verification-windows"
```

`python3 native/tests/test_host_portability.py` 可在当前主机验证 Windows 工具目录/`.exe` 选择、CRLF/BOM 导出清单，以及带空格、中文和 Windows 路径的进程参数边界。这些是可移植性边界测试，不执行 Windows 二进制。

`python3 native/tests/test_relro.py` 覆盖旧LLD将RELRO尾端扩展到未映射页、16KB页保护误伤相邻可写数据、合法末尾部分页三类边界。ELF校验同时检查4KB与目标对齐页大小下的实际LOAD映射。2026-11-13整数方法VM在Android13/4KB真机发现此加载故障，已在`method-vm/relro-padding.ld`补齐实际加载范围，保留RELRO与NDK25/API19兼容；双ART设备结果见主项目IMPLEMENTATION_STATUS.md，不能外推为所有Native目标的设备验收。

测试包括：

- UTF-8、内嵌 NUL、空串、静态初始化、移动与自移动、析构擦除、8 线程并发；临时 owner 访问器必须编译失败。
- VM 的正常结果、移位边界和错误输入；12 个固定向量、每个主机库 20000 个随机向量与独立 Python 公式配对。
- 基线与保护库通过真实 JVM 加载，验证 `JNI_OnLoad`、名称注册和每库 10000 个 JNI 向量。
- 两种 Android ABI 的最终 SO 明文残留、精确导出、build ID/独立符号配对、16 KB ELF LOAD 检查；错误 ABI、缺少导出和不满足的对齐契约必须被拒绝。
- 使用选定 NDK 的 llvm-symbolizer 从独立 `.debug` 将核心函数地址恢复到源码行。该项不等同于实际设备崩溃符号化。

结果写入 `native/build/verification/verification.json`，每个 target 的符号索引位于其 `appshield-symbols/Release`。`build/` 由本目录 `.gitignore` 排除。

2026-11-08 已在 Apple Clang 21、JDK 21、SDK CMake 3.22.1 上，分别使用 NDK 25.2.9519653 和工程方案基线 NDK 28.2.13676358，通过普通 Release、LTO 两轮 host/双 ABI 验证。四组报告均为 PASS；每组主机两库各完成 20012 个数学对照向量与真实 JVM 的 10000 个 JNI 向量，两种 Android ABI 均完成明文 4→0、精确四项导出、16 KB LOAD、build ID/debuglink 与独立调试文件源码行恢复。ASan/UBSan 的主机字符串/VM 单元用例也通过。

| NDK | 普通 Release 证据 | LTO 证据 |
| --- | --- | --- |
| 25.2.9519653 | `build/verification/verification.json` | `build/verification-lto/verification.json` |
| 28.2.13676358（方案基线） | `build/verification-ndk28/verification.json` | `build/verification-ndk28-lto/verification.json` |

同日额外通过 3 项宿主可移植性边界测试，并在 macOS 的中文加空格目录 `build/跨平台 路径` 中，以 `PYTHONIOENCODING=ascii` 验证 NDK 28 双 ABI 的 `--android-only` 构建/索引/符号化路径。该报告为 `build/跨平台 路径/verification.json`，仅证明当前 macOS 宿主上的路径与管道处理，不表示 Windows 执行已验收。

Windows 主机的 NDK 普通/LTO 构建及 Windows/macOS 双客户端验收、Android API/设备矩阵、4 KB/16 KB 真实设备、APK ZIP 对齐、实际崩溃回溯、性能与固定分析预算的逆向评估仍待验证。
