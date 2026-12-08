# Native 基线与保护配对样例

该目录可独立 CMake 构建，不依赖 Android Gradle 工程。`libappshield-sample-baseline` 与 `libappshield-sample-protected` 来自同一源码的不同编译分支；后者使用显式字符串隐藏、整数指令 VM 与四项准确的 C/JNI 导出。

核心函数是一个确定性的 32 位订单指纹示例，不提供密码学哈希用途。输入是 `orderId / amountCents / regionCode`，输出限制为非负 31 位整数；固定向量在 [fingerprint.json](vectors/fingerprint.json)。保护实现错误时返回 `UINT32_MAX`，该值不属于正常输出范围。

`appshield_sample_text` 的输出有 UTF-8 和嵌入 NUL；返回所需字节数。容量不足或目标指针为空时不写入。调用方按长度复制，不从临时字符串借用指针。

运行入口与限制见 [Native 接入文档](../../native/README.md)。实际 JVM 测试类位于 `jni/appshield/sample/NativeCore.java`。Windows 主机可用 `--android-only --ndk <NDK路径>` 检查 Android ELF 交叉编译，当前没有 Windows PE/DLL host 目标；Windows 主机实测仍待验收。交叉编译成功只表示 Android ABI 静态契约通过，Android 安装与设备执行单独保留为待验证项。
